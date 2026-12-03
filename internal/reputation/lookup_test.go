package reputation

import "testing"

// Asignar a _ no ejecuta nada: obliga al compilador a verificar que *Reader
// cumple Lookup. Si alguien cambia la firma de Bad, este test deja de compilar.
var _ Lookup = (*Reader)(nil)

func TestReaderImplementsLookup(t *testing.T) {
	var l Lookup = NewReader(nil, Config{})
	if l == nil {
		t.Fatal("un *Reader real no debe ser un Lookup nil")
	}
}
