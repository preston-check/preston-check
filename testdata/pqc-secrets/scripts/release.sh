#!/bin/sh
gpg --batch --passphrase fixture-passphrase-value --detach-sign dist/app.tar.gz
keytool -genkeypair -keyalg RSA -storepass changeit-fixture-pass -keypass changeit-fixture-pass -alias ca
openssl req -x509 -newkey rsa:4096 -passout pass:fixture-pass-value -days 3650 -keyout ca.key -out ca.crt
