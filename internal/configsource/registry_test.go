package configsource

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

type fakeSrc struct{ loc string }

func (f fakeSrc) Name() string                                     { return "fake:" + f.loc }
func (f fakeSrc) Fetch(context.Context) ([]byte, error)            { return []byte("x"), nil }
func (f fakeSrc) Watch(context.Context, func(reason string)) error { return nil }

func TestOpen(t *testing.T) {
	RegisterSource("fake-test", func(loc string, _ time.Duration, _ *slog.Logger) (Source, error) {
		return fakeSrc{loc}, nil
	})
	s, err := Open("fake-test://bucket/g.yml", 0, nil)
	if err != nil || s.Name() != "fake:bucket/g.yml" {
		t.Fatalf("%v %v", s, err)
	}
	p := filepath.Join(t.TempDir(), "g.yml")
	for _, loc := range []string{p, "file://" + p} {
		s, err := Open(loc, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := s.(*FileSource); !ok {
			t.Fatalf("%q debía ser FileSource, es %T", loc, s)
		}
	}
	if _, err := Open("nada://x", 0, nil); err == nil {
		t.Fatal("esquema sin registrar debe fallar")
	}
}
