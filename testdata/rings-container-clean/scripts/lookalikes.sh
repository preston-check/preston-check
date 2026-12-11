#!/bin/sh
# docker run --privileged is what the docs warn about; this line is a comment
echo "docker run --privileged would be wrong here"
docker run --rm --user 1000:1000 --read-only=true --privileged=false --security-opt no-new-privileges "$IMAGE"
docker run --rm -v /var/run/app.sock:/var/run/app.sock img
docker run --rm -v app-data:/var/run img
docker run --rm -v "$PWD/data:/data" img
docker run --rm --net bridge --pid container:other --ipc shareable img
docker run --rm --cap-add NET_BIND_SERVICE --cap-add chown img
docker run --rm -e "TOKEN=$TOKEN" -e MODE=prod img --privileged --user root -v /var/run/docker.sock:/s
docker build -t img . && docker push img
docker ps --filter name=app
docker compose up -d
