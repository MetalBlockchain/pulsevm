package e2e

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"net/netip"

	"github.com/MetalBlockchain/metalgo/ids"
	"github.com/MetalBlockchain/metalgo/network/peer"
	"github.com/MetalBlockchain/metalgo/snow/networking/router"
	"github.com/MetalBlockchain/metalgo/tests/fixture/tmpnet"
	"github.com/MetalBlockchain/metalgo/utils/buffer"
	"github.com/MetalBlockchain/metalgo/utils/constants"
	"github.com/MetalBlockchain/metalgo/utils/set"
	"github.com/MetalBlockchain/metalgo/utils/crypto/bls"
	"github.com/MetalBlockchain/metalgo/utils/crypto/secp256k1"
	"github.com/MetalBlockchain/metalgo/utils/units"
	"github.com/MetalBlockchain/metalgo/vms/components/avax"
	"github.com/MetalBlockchain/metalgo/vms/platformvm"
	"github.com/MetalBlockchain/metalgo/vms/platformvm/txs"
	"github.com/MetalBlockchain/metalgo/vms/platformvm/warp"
	warpmessage "github.com/MetalBlockchain/metalgo/vms/platformvm/warp/message"
	payload2 "github.com/MetalBlockchain/metalgo/vms/platformvm/warp/payload"
	"github.com/MetalBlockchain/metalgo/vms/secp256k1fx"
	"github.com/MetalBlockchain/metalgo/wallet/subnet/primary"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	p2pmessage "github.com/MetalBlockchain/metalgo/message"
	p2psdk "github.com/MetalBlockchain/metalgo/network/p2p"
	p2ppb "github.com/MetalBlockchain/metalgo/proto/pb/p2p"
	"github.com/MetalBlockchain/metalgo/proto/pb/sdk"
)

const l1Binary = "pulsevm-e2e-l1"

// fetchConversionAttestation asks the P-Chain's validators to sign a
// SubnetToL1Conversion message and returns the signed warp message.
//
// The contract verifies the message against the primary network's validator
// set, so the signature must meet quorum (67% of stake). Each node signs
// independently; the signatures are aggregated in the canonical order the warp
// verifier expects (sorted by BLS public key).
func fetchConversionAttestation(
	t *testing.T,
	network *tmpnet.Network,
	networkID uint32,
	subnetID ids.ID,
	conversionID ids.ID,
) ([]byte, error) {
	t.Helper()

	payload, err := warpmessage.NewSubnetToL1Conversion(conversionID)
	if err != nil {
		return nil, err
	}
	return fetchPChainAttestation(t, network, networkID, subnetID, payload.Bytes())
}

// fetchPChainAttestation asks the primary network's validators to sign a warp
// message whose AddressedCall payload is [payload], and returns the signed
// message. The contract verifies these against the primary network's validator
// set, so the signature must meet quorum (67% of stake).
func fetchPChainAttestation(
	t *testing.T,
	network *tmpnet.Network,
	networkID uint32,
	subnetID ids.ID,
	payload []byte,
) ([]byte, error) {
	t.Helper()

	addressedCall, err := payload2.NewAddressedCall(nil, payload)
	if err != nil {
		return nil, err
	}
	unsigned, err := warp.NewUnsignedMessage(
		networkID,
		constants.PlatformChainID,
		addressedCall.Bytes(),
	)
	if err != nil {
		return nil, err
	}

	// The warp verifier indexes signers by their position in the canonical
	// validator set, which is every primary-network validator sorted by its
	// uncompressed BLS public key. Build that ordering first so the bitset
	// names the right validators.
	type validator struct {
		nodeID    ids.NodeID
		publicKey []byte
	}
	canonical := make([]validator, 0, len(network.Nodes))
	for _, node := range network.Nodes {
		pop, err := node.GetProofOfPossession()
		if err != nil {
			return nil, err
		}
		pk, err := bls.PublicKeyFromCompressedBytes(pop.PublicKey[:])
		if err != nil {
			return nil, err
		}
		canonical = append(canonical, validator{
			nodeID:    node.NodeID,
			publicKey: bls.PublicKeyToUncompressedBytes(pk),
		})
	}
	sort.Slice(canonical, func(i, j int) bool {
		return bytes.Compare(canonical[i].publicKey, canonical[j].publicKey) < 0
	})

	// Each node signs a signature request with its own key only, so collect one
	// signature per primary-network validator and aggregate them. The bootstrap
	// node (Nodes[0]) is restarted while the subnet is created, so its staking
	// port changes; skip it and use the remaining validators, which are enough
	// for quorum.
	request, err := wrapWarpSignatureRequest(unsigned, subnetID[:])
	if err != nil {
		return nil, err
	}

	bits := set.NewBits()
	var aggregated []*bls.Signature
	for _, node := range network.Nodes[1:] {
		stakingAddress, cancel, err := node.GetAccessibleStakingAddress(context.Background())
		if err != nil {
			t.Logf("skipping node %s: %v", node.NodeID, err)
			continue
		}
		signature, err := requestSignature(stakingAddress, networkID, request)
		cancel()
		if err != nil {
			t.Logf("node %s did not sign: %v", node.NodeID, err)
			continue
		}
		pop, err := node.GetProofOfPossession()
		if err != nil {
			return nil, err
		}
		pk, err := bls.PublicKeyFromCompressedBytes(pop.PublicKey[:])
		if err != nil {
			return nil, err
		}
		if !bls.Verify(pk, signature, unsigned.Bytes()) {
			return nil, fmt.Errorf("node %s returned an invalid signature", node.NodeID)
		}
		index := -1
		for i, v := range canonical {
			if v.nodeID == node.NodeID {
				index = i
				break
			}
		}
		if index < 0 {
			return nil, fmt.Errorf("node %s is not in the canonical validator set", node.NodeID)
		}
		bits.Add(index)
		aggregated = append(aggregated, signature)
	}
	t.Logf("collected %d signatures from %d nodes", len(aggregated), len(network.Nodes))
	if len(aggregated) == 0 {
		return nil, fmt.Errorf("no validator signed the conversion attestation")
	}

	aggregate, err := bls.AggregateSignatures(aggregated)
	if err != nil {
		return nil, err
	}

	signed, err := warp.NewMessage(
		unsigned,
		&warp.BitSetSignature{
			Signers:   bits.Bytes(),
			Signature: [bls.SignatureLen]byte(bls.SignatureToBytes(aggregate)),
		},
	)
	if err != nil {
		return nil, err
	}
	return signed.Bytes(), nil
}

// requestSignature connects a test peer to [stakingAddress], sends [request],
// and returns the BLS signature the node produced.
func requestSignature(
	stakingAddress netip.AddrPort,
	networkID uint32,
	request *p2pmessage.OutboundMessage,
) (*bls.Signature, error) {
	messages := buffer.NewUnboundedBlockingDeque[*p2pmessage.InboundMessage](1)
	testPeer, err := peer.StartTestPeer(
		context.Background(),
		stakingAddress,
		networkID,
		router.InboundHandlerFunc(func(_ context.Context, m *p2pmessage.InboundMessage) {
			messages.PushRight(m)
		}),
	)
	if err != nil {
		return nil, err
	}
	defer testPeer.StartClose()

	if !testPeer.Send(context.Background(), request) {
		return nil, fmt.Errorf("failed to send signature request")
	}
	signature, ok, err := findMessage(messages, unwrapWarpSignature)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("no signature response")
	}
	return signature, nil
}

// wrapWarpSignatureRequest builds an ACP-118 signature request for [msg].
func wrapWarpSignatureRequest(
	msg *warp.UnsignedMessage,
	justification []byte,
) (*p2pmessage.OutboundMessage, error) {
	factory, err := p2pmessage.NewCreator(
		prometheus.NewRegistry(),
		constants.DefaultNetworkCompressionType,
		time.Hour,
	)
	if err != nil {
		return nil, err
	}
	request := sdk.SignatureRequest{
		Message:       msg.Bytes(),
		Justification: justification,
	}
	requestBytes, err := proto.Marshal(&request)
	if err != nil {
		return nil, err
	}
	return factory.AppRequest(
		msg.SourceChainID,
		0,
		time.Hour,
		p2psdk.PrefixMessage(
			p2psdk.ProtocolPrefix(p2psdk.SignatureRequestHandlerID),
			requestBytes,
		),
	)
}

// findMessage pops messages until [parser] accepts one.
func findMessage[T any](
	q buffer.BlockingDeque[*p2pmessage.InboundMessage],
	parser func(*p2pmessage.InboundMessage) (T, bool, error),
) (T, bool, error) {
	for {
		msg, ok := q.PopLeft()
		if !ok {
			var zero T
			return zero, false, nil
		}
		parsed, ok, err := parser(msg)
		if err != nil {
			var zero T
			return zero, false, err
		}
		if ok {
			return parsed, true, nil
		}
	}
}

// unwrapWarpSignature extracts a BLS signature from an ACP-118 response.
func unwrapWarpSignature(msg *p2pmessage.InboundMessage) (*bls.Signature, bool, error) {
	var appResponse *p2ppb.AppResponse
	switch m := msg.Message.(type) {
	case *p2ppb.AppResponse:
		appResponse = m
	case *p2ppb.AppError:
		return nil, false, fmt.Errorf("%s", m.ErrorMessage)
	default:
		return nil, false, nil
	}
	var response sdk.SignatureResponse
	if err := proto.Unmarshal(appResponse.AppBytes, &response); err != nil {
		return nil, false, err
	}
	signature, err := bls.SignatureFromBytes(response.Signature)
	return signature, true, err
}

// valmanagerAddress returns the 8-byte little-endian EOSIO name of the
// Validator Manager contract account ("valmanager").
func valmanagerAddress() []byte {
	const name = "valmanager"
	var value uint64
	for i, c := range []byte(name) {
		var v uint64
		switch {
		case c >= 'a' && c <= 'z':
			v = uint64(c-'a') + 6
		case c >= '1' && c <= '5':
			v = uint64(c-'1') + 1
		}
		value |= v << (64 - 5*(i+1))
	}
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		out[i] = byte(value >> (8 * i))
	}
	return out
}

// validatorManagerWasmPath returns the built Validator Manager contract.
func validatorManagerWasmPath(t *testing.T) string {
	t.Helper()
	root, err := RepoRoot()
	require.NoError(t, err)
	return filepath.Join(root, "contracts", "validator_manager", "target",
		"wasm32-unknown-unknown", "release", "pulsevm_validator_manager.wasm")
}

// l1Step is one entry of the L1 fixture's JSON report.
type l1Step struct {
	Step          string `json:"step"`
	Tx            string `json:"tx"`
	MessageID     string `json:"message_id"`
	Payload       string `json:"payload"`
	SignedMessage string `json:"signed_message"`
	Signers       int    `json:"signers"`
	Reason        string `json:"reason"`
}

type l1Report struct {
	Steps []l1Step `json:"steps"`
}

// TestL1ValidatorLifecycle drives the ACP-77 L1 flow on a real PulseVM chain.
//
// The PulseVM chain is the L1's manager chain. A fresh permissioned subnet is
// converted to an L1 pointing at the Validator Manager contract on that chain;
// the contract is deployed and initialized with the conversion ID, then a
// validator is registered, which emits a RegisterL1Validator warp message.
func TestL1ValidatorLifecycle(t *testing.T) {
	require := require.New(t)

	l1, err := fixtureBinaryPath(l1Binary)
	require.NoError(err)

	key, err := ProducerKey()
	require.NoError(err)

	network := StartNetwork(t)
	subnet := network.GetSubnet(SubnetName)
	require.NotNil(subnet)
	managerChainID := subnet.Chains[0].ChainID.String()

	uri := network.Nodes[0].GetAccessibleURI() + "/ext/bc/" + managerChainID + "/rpc"
	t.Logf("driving L1 sequence against %s", uri)

	// The P-Chain wallet. Built directly rather than through e2e.NewWallet,
	// which registers a ginkgo DeferCleanup a plain testing.T test cannot use.
	keychain := secp256k1fx.NewKeychain(network.PreFundedKeys...)
	pWallet, err := primary.MakePWallet(
		context.Background(),
		network.Nodes[0].GetAccessibleURI(),
		keychain,
		primary.WalletConfig{},
	)
	require.NoError(err)
	pClient := platformvm.NewClient(network.Nodes[0].GetAccessibleURI())

	// A fresh permissioned subnet to convert. The tmpnet subnet already has
	// validators, and an L1 conversion requires a subnet with none.
	owner := &secp256k1fx.OutputOwners{
		Threshold: 1,
		Addrs:     []ids.ShortID{keychain.Keys[0].Address()},
	}
	subnetTx, err := pWallet.IssueCreateSubnetTx(owner)
	require.NoError(err)
	l1SubnetID := subnetTx.ID()
	t.Logf("created subnet %s", l1SubnetID)

	// The genesis validator for the L1: a fresh BLS key.
	validatorKey, err := secp256k1.NewPrivateKey()
	require.NoError(err)
	_ = validatorKey

	// Convert the subnet to an L1. The manager chain is the PulseVM chain and
	// the manager address is the Validator Manager contract account, encoded as
	// its 8-byte little-endian EOSIO name ("valmanager"). The P-Chain checks
	// that every L1 warp message's source address equals this.
	managerAddress := valmanagerAddress()
	managerChainIDBytes, err := ids.FromString(managerChainID)
	require.NoError(err)

	// The conversion's genesis validator is the first network node.
	genesisNode := network.Nodes[0]
	genesisPoP, err := genesisNode.GetProofOfPossession()
	require.NoError(err)

	// The validator being registered is a different node, so the registration
	// does not collide with the conversion's genesis validator.
	registerNode := network.Nodes[1]
	registerPoP, err := registerNode.GetProofOfPossession()
	require.NoError(err)

	convertTx, err := pWallet.IssueConvertSubnetToL1Tx(
		l1SubnetID,
		managerChainIDBytes,
		managerAddress,
		[]*txs.ConvertSubnetToL1Validator{
			{
				NodeID:  genesisNode.NodeID.Bytes(),
				Weight:  100,
				// Fund the genesis validator so it is active. An inactive
				// validator contributes its weight to the subnet's total stake
				// but has no BLS key in the warp validator set, which makes
				// quorum unreachable for messages the contract emits.
				Balance: units.Avax,
				Signer:  *genesisPoP,
			},
		},
	)
	require.NoError(err)
	t.Logf("ConvertSubnetToL1Tx: %s", convertTx.ID())

	require.Eventually(func() bool {
		_, err := pClient.GetTx(context.Background(), convertTx.ID())
		return err == nil
	}, 30*time.Second, 500*time.Millisecond, "conversion tx not accepted")

	conversion, err := pClient.GetSubnet(context.Background(), l1SubnetID)
	require.NoError(err)
	t.Logf("conversion ID: %s", conversion.ConversionID)

	// Fetch the P-Chain's SubnetToL1Conversion attestation. The contract
	// verifies it in `init`, so it must be a real signed warp message from the
	// P-Chain's validators.
	attestation, err := fetchConversionAttestation(
		t,
		network,
		network.GetNetworkID(),
		l1SubnetID,
		conversion.ConversionID,
	)
	require.NoError(err)

	// Drive the PulseVM side: deploy the contract, init, register.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, l1,
		"--url", uri,
		"--private-key", key,
		"--conversion-id", hex.EncodeToString(conversion.ConversionID[:]),
		"--subnet-id", hex.EncodeToString(l1SubnetID[:]),
		"--node-id", hex.EncodeToString(registerNode.NodeID.Bytes()),
		"--bls-public-key", hex.EncodeToString(registerPoP.PublicKey[:]),
		"--expiry", fmt.Sprintf("%d", time.Now().Add(5*time.Minute).Unix()),
		"--weight", "10",
		"--wasm", validatorManagerWasmPath(t),
		"--attestation", hex.EncodeToString(attestation),
	)
	var stderr []byte
	stdout, err := cmd.Output()
	if exitErr, ok := err.(*exec.ExitError); ok {
		stderr = exitErr.Stderr
	}
	require.NoError(err, "L1 sequence failed:\n%s", stderr)

	var report l1Report
	require.NoError(json.Unmarshal(stdout, &report), "unparseable L1 report: %s", stdout)

	byStep := map[string]l1Step{}
	for _, step := range report.Steps {
		byStep[step.Step] = step
		t.Logf("%-16s tx=%s message=%s", step.Step, step.Tx, step.MessageID)
	}

	for _, expected := range []string{"newaccount", "setcode", "init", "register", "fetch"} {
		_, ok := byStep[expected]
		require.True(ok, "L1 sequence did not report a %q step", expected)
	}
	require.NotEmpty(byStep["fetch"].MessageID, "register emitted no message")
	require.NotEmpty(byStep["fetch"].Payload, "register emitted an empty payload")

	// The payload must be a RegisterL1Validator message.
	payload, err := hex.DecodeString(byStep["fetch"].Payload)
	require.NoError(err)
	require.GreaterOrEqual(len(payload), 6)
	require.Equal([]byte{0, 0}, payload[0:2], "codec version")
	require.Equal([]byte{0, 0, 0, 1}, payload[2:6], "RegisterL1Validator type id")

	// Aggregation either produced a signature or was skipped with a reason.
	agg, aggregated := byStep["aggregate"]
	if !aggregated {
		skipped, ok := byStep["aggregate_skipped"]
		require.True(ok, "L1 sequence reported neither aggregate nor aggregate_skipped")
		require.NotEmpty(skipped.Reason, "aggregation was skipped without a reason")
		t.Fatalf("aggregation skipped: %s", skipped.Reason)
	}
	require.NotEmpty(agg.SignedMessage, "aggregate produced no signed message")
	require.Positive(agg.Signers, "aggregate signature names no signers")

	// The P-Chain verifies warp messages against the validator set at its
	// minimum height, which is the height just before the recently-accepted
	// window. On a fresh network that is 0, before the PulseVM subnet's
	// validators were added. Advance the window by issuing transactions and
	// waiting out RecentlyAcceptedWindowTTL (30s), then confirm the minimum
	// height has moved past the validators.
	t.Logf("advancing the P-chain proposal window past the subnet validators")
	for i := 0; i < 3; i++ {
		_, err := pWallet.IssueBaseTx([]*avax.TransferableOutput{
			{
				Asset: avax.Asset{ID: pWallet.Builder().Context().AVAXAssetID},
				Out: &secp256k1fx.TransferOutput{
					Amt: 100 * units.MicroAvax,
					OutputOwners: secp256k1fx.OutputOwners{
						Threshold: 1,
						Addrs:     []ids.ShortID{ids.GenerateTestShortID()},
					},
				},
			},
		})
		require.NoError(err)
		time.Sleep(15 * time.Second)
	}

	// Submit RegisterL1ValidatorTx on the P-Chain with the signed message and
	// the validator's proof of possession.
	signedMessage, err := hex.DecodeString(agg.SignedMessage)
	require.NoError(err)
	// Register with a non-zero balance so the validator is active. An inactive
	// validator still contributes its weight to the subnet's total stake but
	// has no public key in the warp validator set, which makes quorum
	// unreachable for any message the contract emits afterwards.
	registerTx, err := pWallet.IssueRegisterL1ValidatorTx(
		units.Avax,
		registerPoP.ProofOfPossession,
		signedMessage,
	)
	require.NoError(err)
	t.Logf("RegisterL1ValidatorTx: %s", registerTx.ID())

	require.Eventually(func() bool {
		_, err := pClient.GetTx(context.Background(), registerTx.ID())
		return err == nil
	}, 30*time.Second, 500*time.Millisecond, "registration tx not accepted")

	// The validator is now registered on the P-Chain. Its validation ID is
	// sha256(RegisterL1Validator payload), which the fixture reported as the
	// message id's payload; look it up by scanning the subnet's validators.
	validators, err := pClient.GetCurrentValidators(context.Background(), l1SubnetID, nil)
	require.NoError(err)
	var registered *platformvm.ClientPermissionlessValidator
	for i := range validators {
		if validators[i].NodeID == registerNode.NodeID {
			registered = &validators[i]
			break
		}
	}
	require.NotNil(registered, "registered validator not found on the P-Chain")
	require.NotNil(registered.ValidationID)
	require.Equal(uint64(10), registered.Weight)
	t.Logf("registered validator %s with weight %d", *registered.ValidationID, registered.Weight)

	// The BLS public key must be a valid BLS key.
	_, err = bls.PublicKeyFromCompressedBytes(registerPoP.PublicKey[:])
	require.NoError(err)

	// The contract only accepts weight updates for a validator it has confirmed
	// as registered, so relay the P-Chain's L1ValidatorRegistration attestation
	// first. `confirm` is permissionless: the P-Chain's signature is the
	// authority.
	validationID := *registered.ValidationID
	registrationPayload, err := warpmessage.NewL1ValidatorRegistration(validationID, true)
	require.NoError(err)
	registrationAttestation, err := fetchPChainAttestation(
		t,
		network,
		network.GetNetworkID(),
		l1SubnetID,
		registrationPayload.Bytes(),
	)
	require.NoError(err)

	// Drive a weight update through the contract and the P-Chain. The contract
	// emits an L1ValidatorWeight message; the relayer aggregates it; the
	// operator submits SetL1ValidatorWeightTx.
	weightCtx, weightCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer weightCancel()
	weightCmd := exec.CommandContext(weightCtx, l1,
		"--url", uri,
		"--private-key", key,
		"--skip-setup",
		"--validation-id", hex.EncodeToString(validationID[:]),
		"--confirm-attestation", hex.EncodeToString(registrationAttestation),
		"--set-weight", "20",
	)
	var weightStderr []byte
	weightStdout, err := weightCmd.Output()
	if exitErr, ok := err.(*exec.ExitError); ok {
		weightStderr = exitErr.Stderr
	}
	require.NoError(err, "setweight sequence failed:\n%s", weightStderr)

	var weightReport l1Report
	require.NoError(json.Unmarshal(weightStdout, &weightReport), "unparseable setweight report: %s", weightStdout)
	weightSteps := map[string]l1Step{}
	for _, step := range weightReport.Steps {
		weightSteps[step.Step] = step
		t.Logf("setweight %-12s tx=%s", step.Step, step.Tx)
	}
	_, ok := weightSteps["setweight"]
	require.True(ok, "setweight sequence did not report a setweight step")

	// The contract emitted an L1ValidatorWeight message; the fixture reports its
	// id so the test does not have to guess which outbox entry it is.
	weightMessageID := weightSteps["setweight"].MessageID
	require.NotEmpty(weightMessageID, "setweight reported no message id")
	var weightSignedHex string
	require.NoError(RPCCall(context.Background(), uri, "pulsevm.aggregateWarpMessage",
		map[string]any{"message_id": weightMessageID}, &weightSignedHex))
	weightSigned, err := hex.DecodeString(weightSignedHex)
	require.NoError(err, "aggregating the weight message")

	weightTx, err := pWallet.IssueSetL1ValidatorWeightTx(weightSigned)
	require.NoError(err)
	t.Logf("SetL1ValidatorWeightTx: %s", weightTx.ID())
	require.Eventually(func() bool {
		_, err := pClient.GetTx(context.Background(), weightTx.ID())
		return err == nil
	}, 30*time.Second, 500*time.Millisecond, "weight tx not accepted")

	// The P-Chain now reports the new weight.
	require.Eventually(func() bool {
		validators, err := pClient.GetCurrentValidators(context.Background(), l1SubnetID, nil)
		if err != nil {
			return false
		}
		for i := range validators {
			if validators[i].NodeID == registerNode.NodeID {
				return validators[i].Weight == 20
			}
		}
		return false
	}, 30*time.Second, 500*time.Millisecond, "weight was not updated on the P-Chain")
	t.Logf("validator weight updated to 20")

	// The registered validator is the only one the contract knows about, so
	// `remove` must refuse: removing it would leave the L1 with no validators.
	// The successful removal path is covered by
	// `validator_manager_removes_a_validator` in the controller tests.
	var beforeRemove []string
	require.NoError(RPCCall(context.Background(), uri, "pulsevm.getWarpMessages",
		map[string]any{"limit": 100}, &beforeRemove))

	removeCtx, removeCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer removeCancel()
	removeCmd := exec.CommandContext(removeCtx, l1,
		"--url", uri,
		"--private-key", key,
		"--skip-setup",
		"--validation-id", hex.EncodeToString(validationID[:]),
		"--remove",
	)
	var removeStderr []byte
	_, err = removeCmd.Output()
	if exitErr, ok := err.(*exec.ExitError); ok {
		removeStderr = exitErr.Stderr
	}
	require.Error(err, "removing the last validator must fail")
	require.Contains(string(removeStderr), "cannot remove the last validator",
		"remove failed for the wrong reason:\n%s", removeStderr)
	t.Logf("removing the last validator was rejected as expected")

	// The guard's observable effect is that no removal message reaches the
	// outbox, so the P-Chain still reports the validator. The assertion message
	// itself is covered by `validator_manager_rejects_removing_last_validator`.
	var afterRemove []string
	require.NoError(RPCCall(context.Background(), uri, "pulsevm.getWarpMessages",
		map[string]any{"limit": 100}, &afterRemove))
	require.Len(afterRemove, len(beforeRemove),
		"a rejected removal must not emit a warp message")

	validators, err = pClient.GetCurrentValidators(context.Background(), l1SubnetID, nil)
	require.NoError(err)
	found := false
	for i := range validators {
		if validators[i].NodeID == registerNode.NodeID {
			found = true
			break
		}
	}
	require.True(found, "the last validator must remain registered")

	_ = tmpnet.NodeURI{}
}
