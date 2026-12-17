package e2e

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/MetalBlockchain/metalgo/ids"
	"github.com/MetalBlockchain/metalgo/tests/fixture/tmpnet"
	"github.com/MetalBlockchain/metalgo/utils/crypto/bls"
	"github.com/MetalBlockchain/metalgo/utils/crypto/secp256k1"
	"github.com/MetalBlockchain/metalgo/utils/units"
	"github.com/MetalBlockchain/metalgo/vms/components/avax"
	"github.com/MetalBlockchain/metalgo/vms/platformvm"
	"github.com/MetalBlockchain/metalgo/vms/platformvm/txs"
	"github.com/MetalBlockchain/metalgo/vms/secp256k1fx"
	"github.com/MetalBlockchain/metalgo/wallet/subnet/primary"
	"github.com/stretchr/testify/require"
)

const l1Binary = "pulsevm-e2e-l1"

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
				Balance: 0,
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
		"--weight", "100",
		"--wasm", validatorManagerWasmPath(t),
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
	registerTx, err := pWallet.IssueRegisterL1ValidatorTx(
		0, // balance: the validator is registered inactive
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
	require.Equal(uint64(100), registered.Weight)
	t.Logf("registered validator %s with weight %d", *registered.ValidationID, registered.Weight)

	// The BLS public key must be a valid BLS key.
	_, err = bls.PublicKeyFromCompressedBytes(registerPoP.PublicKey[:])
	require.NoError(err)
	_ = tmpnet.NodeURI{}
}
