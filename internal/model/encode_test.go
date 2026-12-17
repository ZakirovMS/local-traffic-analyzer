package model

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sugarme/tokenizer"
	"github.com/sugarme/tokenizer/model/wordpiece"
	"github.com/sugarme/tokenizer/normalizer"
	"github.com/sugarme/tokenizer/pretokenizer"
	"github.com/sugarme/tokenizer/processor"
)

var encodeTestVocab = []string{
	"[PAD]",
	"[UNK]",
	"[CLS]",
	"[SEP]",
	"hello",
	"world",
}

func newEncodeTestTokenizer(t *testing.T, vocab []string, addBERTProcessor bool) *tokenizer.Tokenizer {
	t.Helper()

	vocabPath := filepath.Join(t.TempDir(), "vocab.txt")
	content := strings.Join(vocab, "\n") + "\n"
	if err := os.WriteFile(vocabPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write vocabulary: %v", err)
	}

	wp, err := wordpiece.NewWordPieceFromFile(vocabPath, "[UNK]")
	if err != nil {
		t.Fatalf("create WordPiece model: %v", err)
	}

	tk := tokenizer.NewTokenizer(wp)
	tk.WithNormalizer(normalizer.NewBertNormalizer(true, true, true, true))
	tk.WithPreTokenizer(pretokenizer.NewBertPreTokenizer())

	if addBERTProcessor {
		sepID, ok := tk.TokenToId("[SEP]")
		if !ok {
			t.Fatal("test vocabulary does not contain [SEP]")
		}
		clsID, ok := tk.TokenToId("[CLS]")
		if !ok {
			t.Fatal("test vocabulary does not contain [CLS]")
		}

		tk.WithPostProcessor(processor.NewBertProcessing(
			processor.PostToken{Id: sepID, Value: "[SEP]"},
			processor.PostToken{Id: clsID, Value: "[CLS]"},
		))
	}

	return tk
}

type encodeErrorPreTokenizer struct {
	err error
}

func (p encodeErrorPreTokenizer) PreTokenize(_ *tokenizer.PreTokenizedString) (*tokenizer.PreTokenizedString, error) {
	return nil, p.err
}

func TestEncodeBERTEncodesAndPadsShortInput(t *testing.T) {
	tk := newEncodeTestTokenizer(t, encodeTestVocab, true)

	got, err := EncodeBERT(tk, "hello world")
	if err != nil {
		t.Fatalf("EncodeBERT() returned error: %v", err)
	}
	if len(got) != MODEL_SEQUENCE_LEN {
		t.Fatalf("result length = %d, want %d", len(got), MODEL_SEQUENCE_LEN)
	}

	// Vocabulary IDs: [PAD]=0, [UNK]=1, [CLS]=2, [SEP]=3, hello=4, world=5.
	wantPrefix := []int64{2, 4, 5, 3}
	for i, want := range wantPrefix {
		if got[i] != want {
			t.Errorf("result[%d] = %d, want %d", i, got[i], want)
		}
	}
	for i := len(wantPrefix); i < len(got); i++ {
		if got[i] != 0 {
			t.Errorf("padding value at index %d = %d, want [PAD] ID 0", i, got[i])
		}
	}
}

func TestEncodeBERTReturnsFixedLengthForEmptyTextWithBERTSpecialTokens(t *testing.T) {
	tk := newEncodeTestTokenizer(t, encodeTestVocab, true)

	got, err := EncodeBERT(tk, "")
	if err != nil {
		t.Fatalf("EncodeBERT() returned error: %v", err)
	}
	if len(got) != MODEL_SEQUENCE_LEN {
		t.Fatalf("result length = %d, want %d", len(got), MODEL_SEQUENCE_LEN)
	}
	if got[0] != 2 || got[1] != 3 {
		t.Errorf("special token prefix = %v, want [CLS]=2, [SEP]=3", got[:2])
	}
	for i := 2; i < len(got); i++ {
		if got[i] != 0 {
			t.Errorf("padding value at index %d = %d, want [PAD] ID 0", i, got[i])
		}
	}
}

func TestEncodeBERTReturnsEmptySequenceError(t *testing.T) {
	tk := newEncodeTestTokenizer(t, encodeTestVocab, false)

	_, err := EncodeBERT(tk, "")
	if err == nil {
		t.Fatal("EncodeBERT() returned nil error for an empty token sequence")
	}
	if !strings.Contains(err.Error(), "empty token sequence") {
		t.Errorf("error = %q, want empty token sequence error", err)
	}
}

func TestEncodeBERTRejectsMissingPADToken(t *testing.T) {
	vocab := []string{"[UNK]", "[CLS]", "[SEP]", "hello"}
	tk := newEncodeTestTokenizer(t, vocab, false)

	_, err := EncodeBERT(tk, "hello")
	if err == nil {
		t.Fatal("EncodeBERT() returned nil error when [PAD] is missing")
	}
	if !strings.Contains(err.Error(), "[PAD] token not found") {
		t.Errorf("error = %q, want missing [PAD] token error", err)
	}
}

func TestEncodeBERTRejectsMissingSEPToken(t *testing.T) {
	vocab := []string{"[PAD]", "[UNK]", "[CLS]", "hello"}
	tk := newEncodeTestTokenizer(t, vocab, false)

	_, err := EncodeBERT(tk, "hello")
	if err == nil {
		t.Fatal("EncodeBERT() returned nil error when [SEP] is missing")
	}
	if !strings.Contains(err.Error(), "[SEP] token not found") {
		t.Errorf("error = %q, want missing [SEP] token error", err)
	}
}

func TestEncodeBERTWrapsTokenizerError(t *testing.T) {
	tk := newEncodeTestTokenizer(t, encodeTestVocab, false)
	wantErr := errors.New("test pre-tokenizer failure")
	tk.WithPreTokenizer(encodeErrorPreTokenizer{err: wantErr})

	_, err := EncodeBERT(tk, "hello")
	if !errors.Is(err, wantErr) {
		t.Fatalf("EncodeBERT() error = %v, want wrapped error %v", err, wantErr)
	}
	if !strings.HasPrefix(err.Error(), "EncodeBERT: ") {
		t.Errorf("error = %q, want EncodeBERT prefix", err)
	}
}

func TestEncodeBERTWrapsWordPieceError(t *testing.T) {
	// The vocabulary intentionally has no [UNK], so an unknown word makes
	// WordPiece.Tokenize return an error.
	vocab := []string{"[PAD]", "[CLS]", "[SEP]", "hello"}
	tk := newEncodeTestTokenizer(t, vocab, false)

	_, err := EncodeBERT(tk, "not-in-vocabulary")
	if err == nil {
		t.Fatal("EncodeBERT() returned nil error for an unknown word without [UNK]")
	}
	if !strings.HasPrefix(err.Error(), "EncodeBERT: ") {
		t.Errorf("error = %q, want EncodeBERT prefix", err)
	}
	if !strings.Contains(err.Error(), "[UNK]") {
		t.Errorf("error = %q, want missing [UNK] detail", err)
	}
}

func TestEncodeBERTTruncatesLongInputAndKeepsSEPAtEnd(t *testing.T) {
	tk := newEncodeTestTokenizer(t, encodeTestVocab, true)
	input := strings.TrimSpace(strings.Repeat("hello ", MODEL_SEQUENCE_LEN+20))

	got, err := EncodeBERT(tk, input)
	if err != nil {
		t.Fatalf("EncodeBERT() returned error: %v", err)
	}
	if len(got) != MODEL_SEQUENCE_LEN {
		t.Fatalf("result length = %d, want %d", len(got), MODEL_SEQUENCE_LEN)
	}
	if got[0] != 2 {
		t.Errorf("first token ID = %d, want [CLS] ID 2", got[0])
	}
	if got[MODEL_SEQUENCE_LEN-1] != 3 {
		t.Errorf("last token ID = %d, want [SEP] ID 3", got[MODEL_SEQUENCE_LEN-1])
	}
	for i := 1; i < MODEL_SEQUENCE_LEN-1; i++ {
		if got[i] != 4 {
			t.Errorf("token ID at index %d = %d, want hello ID 4", i, got[i])
		}
	}
}

func TestEncodeBERTCanEncodeShortInputAfterLongInput(t *testing.T) {
	tk := newEncodeTestTokenizer(t, encodeTestVocab, true)

	longInput := strings.TrimSpace(strings.Repeat("hello ", MODEL_SEQUENCE_LEN+20))
	if _, err := EncodeBERT(tk, longInput); err != nil {
		t.Fatalf("EncodeBERT(long input) returned error: %v", err)
	}

	got, err := EncodeBERT(tk, "world")
	if err != nil {
		t.Fatalf("EncodeBERT(short input) returned error: %v", err)
	}
	wantPrefix := []int64{2, 5, 3}
	for i, want := range wantPrefix {
		if got[i] != want {
			t.Errorf("result[%d] = %d, want %d", i, got[i], want)
		}
	}
	for i := len(wantPrefix); i < len(got); i++ {
		if got[i] != 0 {
			t.Errorf("padding value at index %d = %d, want [PAD] ID 0", i, got[i])
		}
	}
}
