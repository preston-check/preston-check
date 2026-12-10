#!/bin/sh
signtool sign /f cert.pfx /p fixture-signtool-pass /tr http://timestamp.example app.exe
cosign sign --key cosign.key --passphrase "fixture quoted passphrase" ghcr.io/example/app:1
