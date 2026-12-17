package e2e

import (
	"context"
	"encoding/json"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// warpBinary is the fixture that drives the cross-chain messaging path. Like the
// boot fixture it lives in the Cargo workspace, because transaction signing and
// Antelope serialization already exist there.
const warpBinary = "pulsevm-e2e-warp"

// warpStep is one entry of the fixture's JSON report.
type warpStep struct {
	Step         string `json:"step"`
	Tx           string `json:"tx"`
	MessageID    string `json:"message_id"`
	Payload      string `json:"payload"`
	Signers      int    `json:"signers"`
	SignatureLen int    `json:"signature_len"`
	Reason       string `json:"reason"`
}

type warpReport struct {
	Steps []warpStep `json:"steps"`
}

// TestWarpEmitAndFetch exercises the cross-chain messaging path end to end on a
// real network: a contract emits a message, the chain publishes it to its outbox
// when the block is accepted, and a relayer fetches it by id.
//
// Aggregation is reported but not required: it needs peers that answer ACP-118,
// which a single-validator local network may not provide.
func TestWarpEmitAndFetch(t *testing.T) {
	require := require.New(t)

	warp, err := fixtureBinaryPath(warpBinary)
	require.NoError(err)

	key, err := ProducerKey()
	require.NoError(err)

	network := StartNetwork(t)
	subnet := network.GetSubnet(SubnetName)
	require.NotNil(subnet)
	chainID := subnet.Chains[0].ChainID.String()

	uri := network.Nodes[0].GetAccessibleURI() + "/ext/bc/" + chainID + "/rpc"
	t.Logf("driving warp sequence against %s", uri)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, warp,
		"--url", uri,
		"--private-key", key,
	)
	var stderr []byte
	stdout, err := cmd.Output()
	if exitErr, ok := err.(*exec.ExitError); ok {
		stderr = exitErr.Stderr
	}
	require.NoError(err, "warp sequence failed:\n%s", stderr)

	var report warpReport
	require.NoError(json.Unmarshal(stdout, &report), "unparseable warp report: %s", stdout)

	byStep := map[string]warpStep{}
	for _, step := range report.Steps {
		byStep[step.Step] = step
		t.Logf("%-16s tx=%s message=%s", step.Step, step.Tx, step.MessageID)
	}

	// The contract must have been deployed and called.
	for _, expected := range []string{"newaccount", "setcode", "emit"} {
		step, ok := byStep[expected]
		require.True(ok, "warp sequence did not report a %q step", expected)
		require.NotEmpty(step.Tx, "%q step produced no transaction id", expected)
	}

	// The emitted message must be in the outbox and fetchable by id.
	fetch, ok := byStep["fetch"]
	require.True(ok, "warp sequence did not report a %q step", "fetch")
	require.NotEmpty(fetch.MessageID, "emitted message has no id")
	require.NotEmpty(fetch.Payload, "emitted message has no payload")

	byID, ok := byStep["fetch_by_id"]
	require.True(ok, "warp sequence did not report a %q step", "fetch_by_id")
	require.Equal(fetch.MessageID, byID.MessageID)

	// Aggregation either produced a signature or was skipped with a reason.
	if agg, ok := byStep["aggregate"]; ok {
		require.NotEmpty(agg.MessageID)
		require.Positive(agg.Signers, "aggregate signature names no signers")
		require.Positive(agg.SignatureLen, "aggregate signature is empty")
	} else {
		skipped, ok := byStep["aggregate_skipped"]
		require.True(ok, "warp sequence reported neither aggregate nor aggregate_skipped")
		require.NotEmpty(skipped.Reason, "aggregation was skipped without a reason")
		t.Logf("aggregation skipped: %s", skipped.Reason)
	}
}
