package model

import (
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"github.com/sugarme/tokenizer"
	"github.com/sugarme/tokenizer/pretrained"
	ort "github.com/yalue/onnxruntime_go"
)

const (
	MODEL_BATCH_SIZE   = 512
	MODEL_SEQUENCE_LEN = 59
)

type Prediction struct {
	MaliciousProbability float32
	BenignProbability    float32
}

type Engine struct {
	mu        sync.Mutex
	tokenizer *tokenizer.Tokenizer
	input     *ort.Tensor[int64]
	output    *ort.Tensor[float32]
	session   *ort.AdvancedSession
}

func NewEngine(
	runtimeLibrary,
	modelPath, vocabPath string,
) (*Engine, error) {
	ort.SetSharedLibraryPath(runtimeLibrary)
	if err := ort.InitializeEnvironment(); err != nil {
		return nil, fmt.Errorf("NewEngine: initialize ONNX Runtime: %w", err)
	}

	cleanupEnvironment := true
	defer func() {
		if cleanupEnvironment {
			_ = ort.DestroyEnvironment()
		}
	}()

	tk, err := pretrained.FromFile(vocabPath)
	if err != nil {
		return nil, fmt.Errorf("NewEngine: load vocab: %w", err)
	}

	inputData := make([]int64, MODEL_BATCH_SIZE*MODEL_SEQUENCE_LEN)
	inputTensor, err := ort.NewTensor(ort.NewShape(MODEL_BATCH_SIZE, MODEL_SEQUENCE_LEN), inputData)
	if err != nil {
		return nil, fmt.Errorf("NewEngine: create ONNX input tensor: %w", err)
	}

	outputTensor, err := ort.NewEmptyTensor[float32](ort.NewShape(MODEL_BATCH_SIZE, 2))
	if err != nil {
		_ = inputTensor.Destroy()
		return nil, fmt.Errorf("NewEngine: create ONNX output tensor: %w", err)
	}

	session, err := ort.NewAdvancedSession(
		modelPath,
		[]string{"input.1"},
		[]string{"1532"},
		[]ort.Value{inputTensor},
		[]ort.Value{outputTensor},
		nil,
	)
	if err != nil {
		_ = outputTensor.Destroy()
		_ = inputTensor.Destroy()
		return nil, fmt.Errorf("NewEngine: create ONNX session: %w", err)
	}

	cleanupEnvironment = false

	return &Engine{
			tokenizer: tk,
			input:     inputTensor,
			output:    outputTensor,
			session:   session,
		},
		nil
}

func (e *Engine) Close() {
	if e.session != nil {
		_ = e.session.Destroy()
	}
	if e.output != nil {
		_ = e.output.Destroy()
	}
	if e.input != nil {
		_ = e.input.Destroy()
	}
	_ = ort.DestroyEnvironment()
}

func (e *Engine) Predict(logs []ltalog.LtaLog) ([]Prediction, error) {
	if len(logs) == 0 {
		return nil, nil
	}
	if len(logs) > MODEL_BATCH_SIZE {
		return nil,
			fmt.Errorf("Predict: received %d records; maximum is %d", len(logs), MODEL_BATCH_SIZE)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	inputData := e.input.GetData()
	for i := range inputData {
		inputData[i] = 0
	}

	for i, item := range logs {
		tokens, err := EncodeBERT(e.tokenizer, FormatSentence(item))
		if err != nil {
			return nil, fmt.Errorf("Predict: %w", err)
		}

		copy(inputData[i*MODEL_SEQUENCE_LEN:(i+1)*MODEL_SEQUENCE_LEN], tokens)
	}

	if err := e.session.Run(); err != nil {
		return nil, fmt.Errorf("Predict: run ONNX inference: %w", err)
	}

	logits := e.output.GetData()
	if len(logits) != MODEL_BATCH_SIZE*2 {
		return nil,
			fmt.Errorf(
				"Predict: unexpected ONNX output length %d; expected %d",
				len(logits),
				MODEL_BATCH_SIZE*2,
			)
	}

	predictions := make([]Prediction, len(logs))
	for i := range logs {
		malicious, benign, err := softmax2(logits[2*i], logits[2*i+1])
		if err != nil {
			return nil, fmt.Errorf("Predict: invalid logits for row %d: %w", i, err)
		}

		predictions[i] = Prediction{MaliciousProbability: malicious, BenignProbability: benign}
	}

	return predictions, nil
}

func FormatSentence(item ltalog.LtaLog) string {
	return fmt.Sprintf(
		"response port is %d. "+
			"transport protocol is %s. "+
			"connection state is %s. "+
			"number of packets sent by the origin is %d. "+
			"number of IP level bytes sent by the originator is %d. "+
			"number of IP level bytes sent by the responder is %d.",
		item.RespPort, item.Proto, item.ConnState,
		item.OrigPkts, item.OrigIPBytes, item.RespIPBytes,
	)
}

func softmax2(a, b float32) (float32, float32, error) {
	if math.IsNaN(float64(a)) || math.IsNaN(float64(b)) ||
		math.IsInf(float64(a), 0) || math.IsInf(float64(b), 0) {
		return 0, 0, fmt.Errorf("softmax2: non-finite logit pair [%v, %v]", a, b)
	}

	maxLogit := math.Max(float64(a), float64(b))
	expA := math.Exp(float64(a) - maxLogit)
	expB := math.Exp(float64(b) - maxLogit)
	denominator := expA + expB

	if denominator == 0 || math.IsNaN(denominator) || math.IsInf(denominator, 0) {
		return 0, 0, errors.New("softmax2: softmax denominator is not finite")
	}

	return float32(expA / denominator), float32(expB / denominator), nil
}
