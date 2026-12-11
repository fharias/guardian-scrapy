package reputation

import (
	"context"
	"testing"
)

// Asignar a _ no ejecuta nada: obliga al compilador a verificar que *Reader
// cumple Lookup. Si alguien cambia la firma de Bad, este test deja de compilar.
var _ Lookup = (*Reader)(nil)

func TestReaderImplementsLookup(t *testing.T) {
	var l Lookup = NewReader(nil, Config{})
	if l == nil {
		t.Fatal("un *Reader real no debe ser un Lookup nil")
	}
}

type fakeLookup struct{}

func (fakeLookup) Bad(context.Context, string, string) (bool, int64, error) { return true, 7, nil }

func TestRegisterLookup(t *testing.T) {
	RegisterLookup("fake-test", func(LookupDeps) (Lookup, error) { return fakeLookup{}, nil })
	if !KnownStore("FAKE-test") || !KnownStore("") || !KnownStore("redis") || KnownStore("nada") {
		t.Fatal("KnownStore")
	}
	l, err := NewLookup("fake-test", LookupDeps{})
	if err != nil {
		t.Fatal(err)
	}
	if bad, n, _ := l.Bad(context.Background(), "web", "ja4"); !bad || n != 7 {
		t.Fatal("el Lookup registrado no se usó")
	}
	if _, err := NewLookup("nada", LookupDeps{}); err == nil {
		t.Fatal("debía fallar")
	}
	cfg := Config{Enabled: true, Store: "nada"}.WithDefaults()
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate debe rechazar un store sin registrar")
	}
	cfg.Store = "fake-test"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRegisterLookupReservado(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("esperaba pánico")
		}
	}()
	RegisterLookup("redis", func(LookupDeps) (Lookup, error) { return nil, nil })
}
