package model

import (
	"math"
	"strings"
	"testing"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
)

func TestFormatSentenceMapsAllFields(t *testing.T) {
	item := ltalog.LtaLog{
		RespPort:    443,
		Proto:       "tcp",
		ConnState:   "SF",
		OrigPkts:    12,
		OrigIPBytes: 2048,
		RespIPBytes: 4096,
	}

	want := "response port is 443. " +
		"transport protocol is tcp. " +
		"connection state is SF. " +
		"number of packets sent by the origin is 12. " +
		"number of IP level bytes sent by the originator is 2048. " +
		"number of IP level bytes sent by the responder is 4096."

	if got := FormatSentence(item); got != want {
		t.Errorf("FormatSentence() = %q, want %q", got, want)
	}
}

func TestFormatSentenceHandlesZeroValues(t *testing.T) {
	var item ltalog.LtaLog

	want := "response port is 0. " +
		"transport protocol is . " +
		"connection state is . " +
		"number of packets sent by the origin is 0. " +
		"number of IP level bytes sent by the originator is 0. " +
		"number of IP level bytes sent by the responder is 0."

	if got := FormatSentence(item); got != want {
		t.Errorf("FormatSentence() = %q, want %q", got, want)
	}
}

func TestSoftmax2ValidLogits(t *testing.T) {
	tests := []struct {
		name      string
		a         float32
		b         float32
		wantA     float32
		wantB     float32
		tolerance float32
	}{
		{
			name:      "equal zero logits",
			a:         0,
			b:         0,
			wantA:     0.5,
			wantB:     0.5,
			tolerance: 1e-6,
		},
		{
			name:      "first logit is greater",
			a:         2,
			b:         1,
			wantA:     0.7310586,
			wantB:     0.2689414,
			tolerance: 1e-6,
		},
		{
			name:      "second logit is greater",
			a:         -2,
			b:         -1,
			wantA:     0.2689414,
			wantB:     0.7310586,
			tolerance: 1e-6,
		},
		{
			name:      "equal large logits",
			a:         1000,
			b:         1000,
			wantA:     0.5,
			wantB:     0.5,
			tolerance: 1e-6,
		},
		{
			name:      "large difference",
			a:         1000,
			b:         -1000,
			wantA:     1,
			wantB:     0,
			tolerance: 1e-6,
		},
		{
			name:      "large negative difference",
			a:         -1000,
			b:         1000,
			wantA:     0,
			wantB:     1,
			tolerance: 1e-6,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotA, gotB, err := softmax2(tt.a, tt.b)
			if err != nil {
				t.Fatalf("softmax2() returned unexpected error: %v", err)
			}

			if math.Abs(float64(gotA-tt.wantA)) > float64(tt.tolerance) {
				t.Errorf("first probability = %v, want %v", gotA, tt.wantA)
			}
			if math.Abs(float64(gotB-tt.wantB)) > float64(tt.tolerance) {
				t.Errorf("second probability = %v, want %v", gotB, tt.wantB)
			}
		})
	}
}

func TestSoftmax2ReturnsNormalizedProbabilities(t *testing.T) {
	tests := []struct {
		name string
		a    float32
		b    float32
	}{
		{name: "both positive", a: 3, b: 7},
		{name: "both negative", a: -8, b: -3},
		{name: "mixed signs", a: -4, b: 6},
		{name: "equal logits", a: 42, b: 42},
		{name: "large magnitude", a: 1e30, b: -1e30},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotA, gotB, err := softmax2(tt.a, tt.b)
			if err != nil {
				t.Fatalf("softmax2() returned unexpected error: %v", err)
			}

			if gotA < 0 || gotA > 1 {
				t.Errorf("first probability = %v, want value in [0, 1]", gotA)
			}
			if gotB < 0 || gotB > 1 {
				t.Errorf("second probability = %v, want value in [0, 1]", gotB)
			}
			if math.Abs(float64(gotA+gotB-1)) > 1e-6 {
				t.Errorf("probability sum = %v, want 1", gotA+gotB)
			}
		})
	}
}

func TestSoftmax2RejectsNonFiniteLogits(t *testing.T) {
	positiveInfinity := float32(math.Inf(1))
	negativeInfinity := float32(math.Inf(-1))
	nan := float32(math.NaN())

	tests := []struct {
		name string
		a    float32
		b    float32
	}{
		{name: "NaN in first logit", a: nan, b: 0},
		{name: "NaN in second logit", a: 0, b: nan},
		{name: "positive infinity in first logit", a: positiveInfinity, b: 0},
		{name: "negative infinity in first logit", a: negativeInfinity, b: 0},
		{name: "positive infinity in second logit", a: 0, b: positiveInfinity},
		{name: "negative infinity in second logit", a: 0, b: negativeInfinity},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotA, gotB, err := softmax2(tt.a, tt.b)
			if err == nil {
				t.Fatalf("softmax2() error = nil, want an error")
			}
			if !strings.Contains(err.Error(), "non-finite logit pair") {
				t.Errorf("error = %q, want non-finite logit error", err)
			}
			if gotA != 0 || gotB != 0 {
				t.Errorf("probabilities = (%v, %v), want (0, 0) on error", gotA, gotB)
			}
		})
	}
}

func TestPredictEmptyLogsReturnsNilWithoutRuntime(t *testing.T) {
	var engine *Engine

	tests := []struct {
		name string
		logs []ltalog.LtaLog
	}{
		{name: "nil slice", logs: nil},
		{name: "empty slice", logs: []ltalog.LtaLog{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := engine.Predict(tt.logs)
			if err != nil {
				t.Fatalf("Predict() returned unexpected error: %v", err)
			}
			if got != nil {
				t.Errorf("Predict() = %v, want nil", got)
			}
		})
	}
}

func TestPredictRejectsBatchAboveLimitBeforeRuntimeAccess(t *testing.T) {
	var engine *Engine
	logs := make([]ltalog.LtaLog, MODEL_BATCH_SIZE+1)

	got, err := engine.Predict(logs)
	if err == nil {
		t.Fatal("Predict() returned nil error for oversized batch")
	}
	if got != nil {
		t.Errorf("Predict() = %v, want nil on error", got)
	}

	wantMessage := "received 513 records; maximum is 512"
	if !strings.Contains(err.Error(), wantMessage) {
		t.Errorf("error = %q, want it to contain %q", err, wantMessage)
	}
}
