package mpc

import "github.com/bnb-chain/tss-lib/ecdsa/signing"

var _ = signing.NewLocalParty

func sign(party Party, msg Message, maxRetries int) {
	for attempt := 0; attempt < maxRetries; attempt++ {
		if err := party.Update(msg); err == nil {
			return
		}
	}
}
