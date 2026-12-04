.PHONY: lint test test-short test-integration test-python coverage fmt tidy deps-check golden

lint:
	cd auditkit && golangci-lint run --config ../.golangci.yml ./...

test: test-short test-python

test-short:
	cd auditkit && go test -race -short -count=1 ./...

# Needs AUDITKIT_TEST_LOKI_URL (and optionally AUDITKIT_TEST_AUDIT_SERVER_URL).
test-integration:
	cd auditkit && go test -race -count=1 -run Integration ./...

test-python:
	python -m pytest -q -p no:cacheprovider redacto_audit_log_kit/tests

coverage:
	cd auditkit && go test -race -short -coverpkg=./... -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

fmt:
	cd auditkit && goimports -w -local github.com/redactolabs/redacto_audit_log_kit . && gofmt -w .

tidy:
	cd auditkit && go mod tidy

deps-check: tidy
	git diff --exit-code auditkit/go.mod
	test ! -e auditkit/go.sum

# Rewrites auditkit/testdata/golden from the Python kit after a deliberate change.
golden:
	python redacto_audit_log_kit/tests/test_golden.py --write
