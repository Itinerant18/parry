.PHONY: build daemon test race lint vuln bench install clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o parry ./cmd/parry

daemon:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o parryd ./cmd/parryd

test:
	CGO_ENABLED=0 go test -v ./...

race:
	go test -race -v ./...

lint:
	golangci-lint run

vuln:
	govulncheck ./...

bench:
	CGO_ENABLED=0 go test -run='^$$' -bench=. -benchmem ./...

install:
	CGO_ENABLED=0 go install -trimpath -ldflags="-s -w" ./cmd/parry

clean:
	$(RM) ./parry ./parryd
