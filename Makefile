.PHONY: build fmt vet clean

build:
	go build -o bin/vmboot ./cmd/vmboot
	go build -o bin/viewer ./cmd/viewer
	codesign -s - --entitlements entitlements.plist -f bin/vmboot

fmt:
	gofmt -l -w .

vet:
	go vet ./...

clean:
	rm -rf bin
