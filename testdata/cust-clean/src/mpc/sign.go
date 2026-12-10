package mpc

import (
	"errors"

	"github.com/bnb-chain/tss-lib/ecdsa/signing"
)

var _ = signing.NewLocalParty
var ErrAbort = errors.New("abort")

func sign(party Party, msg Message, maxRetries int) error {
	for attempt := 0; attempt < maxRetries; attempt++ {
		err := party.Update(msg)
		if errors.Is(err, ErrAbort) {
			return err // never retry past an abort: blame and start a fresh session
		}
		if err == nil {
			return nil
		}
	}
	return nil
}
