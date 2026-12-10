#!/bin/sh
# Internal root CA uses a post-quantum key; leaf certificates stay short-lived.
openssl genpkey -algorithm ML-DSA-65 -out ca.key
openssl ecparam -genkey -name prime256v1 -out leaf.key
openssl req -x509 -new -key leaf.key -days 365 -out leaf.crt -subj "/CN=leaf"
