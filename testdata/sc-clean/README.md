# Demo custody CLI (clean)

Download, verify, then install:

    curl -fsSLO https://downloads.example.invalid/custody-cli-1.2.3.tar.gz
    curl -fsSLO https://downloads.example.invalid/custody-cli-1.2.3.tar.gz.sha256
    sha256sum -c custody-cli-1.2.3.tar.gz.sha256

Pinned and official forms:

    brew install jq
    brew tap homebrew/cask
    brew install homebrew/core/wget
    npx -y create-thing@1.2.3
    npm install -g custody-cli@1.2.3
    go install example.invalid/custody/cmd/custody@v1.2.3
    pip install -r requirements.txt --index-url https://pypi.example.invalid/simple
    pip install git+https://example.invalid/custody/agent.git@0123456789abcdef0123456789abcdef01234567
    pip install --require-hashes -r requirements.lock
