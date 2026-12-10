#!/bin/sh
# Internal root CA for service mesh mTLS.
openssl req -x509 -newkey rsa:4096 -days 3650 -nodes -keyout ca.key -out ca.crt -subj "/CN=Internal Root CA"
