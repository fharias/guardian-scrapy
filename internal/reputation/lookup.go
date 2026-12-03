package reputation

import "context"

// Lookup es lo único que el resto de Guardian necesita saber de un store de
// reputación: si un JA4 tiene mala reputación en una app. *Reader (Valkey) ya
// lo cumple; otro store puede cumplirlo sin tocar el middleware.
//
// Contrato: ante un error devuelve false y el error (fail-open); quien llama
// registra el error y sigue.
type Lookup interface {
	Bad(ctx context.Context, app, ja4 string) (bad bool, count int64, err error)
}
