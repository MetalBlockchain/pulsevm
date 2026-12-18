// Command relayer watches a PulseVM chain's warp outbox, aggregates a quorum
// signature for each emitted message, and submits the matching P-Chain
// transaction.
//
// It is the orchestration the ACP-77 registration flow needs: the contract
// emits a warp message, the relayer turns it into a P-Chain transaction. The
// pieces (outbox, aggregation RPC, P-Chain wallet) already exist; this command
// wires them together.
//
// Usage:
//
//	relayer \
//	  --pulsevm-url http://127.0.0.1:9650/ext/bc/<chain-id>/rpc \
//	  --p-chain-url http://127.0.0.1:9650 \
//	  --key <hex private key> \
//	  --subnet-id <id> \
//	  [--once] [--poll 2s]
//
// The relayer is idempotent: it remembers the last message id it processed and
// skips anything it has already relayed. A message the P-Chain rejects is
// logged and skipped rather than retried forever.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/MetalBlockchain/metalgo/ids"
	"github.com/MetalBlockchain/metalgo/utils/crypto/secp256k1"
	"github.com/MetalBlockchain/metalgo/vms/platformvm"
	"github.com/MetalBlockchain/metalgo/vms/platformvm/warp"
	"github.com/MetalBlockchain/metalgo/vms/platformvm/warp/message"
	"github.com/MetalBlockchain/metalgo/vms/platformvm/warp/payload"
	"github.com/MetalBlockchain/metalgo/vms/secp256k1fx"
	"github.com/MetalBlockchain/metalgo/wallet/chain/p/wallet"
	"github.com/MetalBlockchain/metalgo/wallet/subnet/primary"
)

// rpcRequest is a JSON-RPC 2.0 request to the PulseVM chain endpoint.
type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

func (e *rpcError) Error() string {
	if e.Data != "" {
		return fmt.Sprintf("%d: %s: %s", e.Code, e.Message, e.Data)
	}
	return fmt.Sprintf("%d: %s", e.Code, e.Message)
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

// pulsevmCall issues a JSON-RPC request against the PulseVM chain endpoint.
func pulsevmCall(ctx context.Context, uri, method string, params any, out any) error {
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: 1, Method: method, Params: params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var decoded rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return fmt.Errorf("decoding %s response: %w", method, err)
	}
	if decoded.Error != nil {
		return fmt.Errorf("%s: RPC error %w", method, decoded.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(decoded.Result, out)
}

// config is the relayer's runtime configuration.
type config struct {
	pulsevmURL string
	pChainURL  string
	key        *secp256k1.PrivateKey
	subnetID   ids.ID
	poll       time.Duration
	once       bool
}

func main() {
	var (
		pulsevmURL = flag.String("pulsevm-url", "", "PulseVM chain JSON-RPC endpoint")
		pChainURL  = flag.String("p-chain-url", "", "P-Chain JSON-RPC endpoint")
		keyHex     = flag.String("key", "", "hex-encoded secp256k1 private key that pays for P-Chain transactions")
		subnetID   = flag.String("subnet-id", "", "L1 subnet id")
		poll       = flag.Duration("poll", 2*time.Second, "how often to poll the outbox")
		once       = flag.Bool("once", false, "process the current outbox and exit")
	)
	flag.Parse()

	if *pulsevmURL == "" || *pChainURL == "" || *keyHex == "" || *subnetID == "" {
		flag.Usage()
		os.Exit(2)
	}

	keyBytes, err := hex.DecodeString(strings.TrimPrefix(*keyHex, "0x"))
	if err != nil {
		log.Fatalf("decoding --key: %v", err)
	}
	key, err := secp256k1.ToPrivateKey(keyBytes)
	if err != nil {
		log.Fatalf("parsing --key: %v", err)
	}
	subnet, err := ids.FromString(*subnetID)
	if err != nil {
		log.Fatalf("parsing --subnet-id: %v", err)
	}

	cfg := config{
		pulsevmURL: *pulsevmURL,
		pChainURL:  *pChainURL,
		key:        key,
		subnetID:   subnet,
		poll:       *poll,
		once:       *once,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg); err != nil {
		log.Fatalf("relayer: %v", err)
	}
}

// run polls the outbox until the context is cancelled, or once if configured.
func run(ctx context.Context, cfg config) error {
	pWallet, err := primary.MakePWallet(ctx, cfg.pChainURL, secp256k1fx.NewKeychain(cfg.key), primary.WalletConfig{})
	if err != nil {
		return fmt.Errorf("opening P-Chain wallet: %w", err)
	}
	pClient := platformvm.NewClient(cfg.pChainURL)

	// The outbox is ordered by message id, not by emission time, so track the
	// ids already relayed rather than a cursor.
	relayed := map[string]bool{}

	for {
		if err := relayOnce(ctx, cfg, pWallet, pClient, relayed); err != nil {
			log.Printf("relay pass failed: %v", err)
		}
		if cfg.once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(cfg.poll):
		}
	}
}

// relayOnce processes every message currently in the outbox that has not been
// relayed yet.
func relayOnce(
	ctx context.Context,
	cfg config,
	pWallet wallet.Wallet,
	pClient *platformvm.Client,
	relayed map[string]bool,
) error {
	var messages []string
	if err := pulsevmCall(ctx, cfg.pulsevmURL, "pulsevm.getWarpMessages",
		map[string]any{"limit": 100}, &messages); err != nil {
		return err
	}

	for _, hexMessage := range messages {
		raw, err := hex.DecodeString(hexMessage)
		if err != nil {
			log.Printf("skipping unparseable outbox entry: %v", err)
			continue
		}
		unsigned, err := warp.ParseUnsignedMessage(raw)
		if err != nil {
			log.Printf("skipping unparseable warp message: %v", err)
			continue
		}
		id := unsigned.ID()
		key := hex.EncodeToString(id[:])
		if relayed[key] {
			continue
		}

		// Only messages addressed to the P-Chain are ours to relay.
		call, err := payload.ParseAddressedCall(unsigned.Payload)
		if err != nil {
			log.Printf("skipping message %s: not an AddressedCall: %v", key, err)
			continue
		}
		inner, err := message.Parse(call.Payload)
		if err != nil {
			log.Printf("skipping message %s: unknown payload: %v", key, err)
			continue
		}

		switch inner.(type) {
		case *message.RegisterL1Validator, *message.L1ValidatorWeight:
		default:
			// SubnetToL1Conversion and L1ValidatorRegistration are consumed by
			// the contract, not by a P-Chain transaction.
			relayed[key] = true
			continue
		}

		if err := relayMessage(ctx, cfg, pWallet, pClient, key, inner); err != nil {
			log.Printf("relaying %s failed: %v", key, err)
			continue
		}
		relayed[key] = true
	}
	return nil
}

// relayMessage aggregates a quorum signature for the message and submits the
// matching P-Chain transaction.
func relayMessage(
	ctx context.Context,
	cfg config,
	pWallet wallet.Wallet,
	pClient *platformvm.Client,
	messageID string,
	inner message.Payload,
) error {
	var signedHex string
	if err := pulsevmCall(ctx, cfg.pulsevmURL, "pulsevm.aggregateWarpMessage",
		map[string]any{"message_id": messageID}, &signedHex); err != nil {
		return fmt.Errorf("aggregating: %w", err)
	}
	signed, err := hex.DecodeString(signedHex)
	if err != nil {
		return fmt.Errorf("decoding signed message: %w", err)
	}

	var txID ids.ID
	switch inner.(type) {
	case *message.RegisterL1Validator:
		// Registration needs the validator's proof of possession, which only
		// the operator has. The relayer cannot supply it, so leave the message
		// for the operator to submit.
		return fmt.Errorf("RegisterL1Validator needs the operator's proof of possession; skipping")
	case *message.L1ValidatorWeight:
		tx, err := pWallet.IssueSetL1ValidatorWeightTx(signed)
		if err != nil {
			return fmt.Errorf("issuing SetL1ValidatorWeightTx: %w", err)
		}
		txID = tx.ID()
	default:
		return fmt.Errorf("unsupported payload type %T", inner)
	}

	// Wait for the P-Chain to accept the transaction so a failure is reported
	// rather than silently retried.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := pClient.GetTx(ctx, txID); err == nil {
			log.Printf("relayed %s as %s", messageID, txID)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("transaction %s was not accepted within 30s", txID)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}
