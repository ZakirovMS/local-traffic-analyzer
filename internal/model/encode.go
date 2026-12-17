package model

import (
	"errors"
	"fmt"

	"github.com/sugarme/tokenizer"
)

func EncodeBERT(tk *tokenizer.Tokenizer, text string) ([]int64, error) {
	padID, ok := tk.TokenToId("[PAD]")
	if !ok {
		return nil, errors.New("EncodeBERT: [PAD] token not found")
	}

	sepID, ok := tk.TokenToId("[SEP]")
	if !ok {
		return nil, errors.New("EncodeBERT: [SEP] token not found")
	}

	tk.WithTruncation(&tokenizer.TruncationParams{
		MaxLength: MODEL_SEQUENCE_LEN,
		Strategy:  tokenizer.LongestFirst,
		Stride:    0,
	})

	encoding, err := tk.EncodeSingle(text, true)
	if err != nil {
		return nil, fmt.Errorf("EncodeBERT: %w", err)
	}

	ids := encoding.GetIds()
	if len(ids) == 0 {
		return nil, errors.New("EncodeBERT: empty token sequence")
	}
	if len(ids) > MODEL_SEQUENCE_LEN {
		ids = append([]int(nil), ids[:MODEL_SEQUENCE_LEN]...)
		ids[MODEL_SEQUENCE_LEN-1] = sepID
	}

	result := make([]int64, MODEL_SEQUENCE_LEN)

	for i := range result {
		result[i] = int64(padID)
	}

	for i, id := range ids {
		result[i] = int64(id)
	}

	return result, nil
}
