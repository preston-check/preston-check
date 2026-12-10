package main

import "crypto/tls"

func serverConfig() *tls.Config {
	return &tls.Config{
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		CipherSuites:     []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
	}
}
