package secure

// Compile-time proof that this package's codec can satisfy the interface the
// receiver now depends on. If the signatures disagree this file does not build,
// which is a stronger statement than any runtime assertion.
import "github.com/liqdmetal/spore/internal/whisper"

var _ whisper.RefusalExplainer = (*Codec)(nil)
