package api

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-lambda-go/events"

	"htpasswd-generator/internal/htpasswd"
)

func TestHandleLambdaAcceptsBase64EncodedMultipartFormData(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	app.generateLine = func(username string, password []byte, options htpasswd.Options) (string, error) {
		if username != "alice" {
			t.Fatalf("expected username alice, got %q", username)
		}
		if string(password) != "secret" {
			t.Fatalf("expected password secret, got %q", string(password))
		}
		if options.Algorithm != htpasswd.AlgAPR1 {
			t.Fatalf("expected apr1 algorithm, got %q", options.Algorithm)
		}
		return "alice:lambda-hash", nil
	}

	req := newMultipartRequest(t, map[string]string{
		"username":  "alice",
		"password":  "secret",
		"algorithm": "apr1",
	}, "", "", nil)
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("ReadAll returned error: %v", err)
	}

	resp, err := app.HandleLambda(context.Background(), events.APIGatewayV2HTTPRequest{
		Body:            base64.StdEncoding.EncodeToString(body),
		IsBase64Encoded: true,
		RawPath:         "/v1/htpasswd",
		Headers: map[string]string{
			"Content-Type": req.Header.Get("Content-Type"),
		},
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{
				Method: http.MethodPost,
				Path:   "/v1/htpasswd",
			},
		},
	})
	if err != nil {
		t.Fatalf("HandleLambda returned error: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d with body %q", resp.StatusCode, resp.Body)
	}
	if !strings.Contains(resp.Body, `"line":"alice:lambda-hash"`) {
		t.Fatalf("expected JSON success body, got %q", resp.Body)
	}
}
