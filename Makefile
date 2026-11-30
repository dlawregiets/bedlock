BIN = bedlock

all: arm64

build:
	mkdir -p build
	CGO_ENABLED=0 go build -o build/$(BIN) .

arm64:
	mkdir -p build
	CGO_ENABLED=0 GOARCH=arm64 GOOS=linux go build -o build/$(BIN) .

clean:
	rm -f build/

.PHONY: all build arm64 clean
