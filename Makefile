.PHONY: test test-e2e test-e2e-fec lint lint_install

export GOTOOLCHAIN := local
unexport GOROOT

test:
	go test -v -count=1 -race ./...

test-e2e:
	cd e2e && go test -v -count=1 -timeout 10m ./...

fmt:
	@golangci-lint fmt
	@cd e2e && golangci-lint fmt

lint:
	go mod tidy -diff
	GOOS=linux golangci-lint run ./...
	GOOS=android GOARCH=arm64 golangci-lint run ./...
	GOOS=windows golangci-lint run ./...
	GOOS=darwin golangci-lint run ./...
	GOOS=freebsd golangci-lint run ./...
	cd e2e && go mod tidy -diff
	cd e2e && GOOS=linux golangci-lint run ./...

lint_install:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest