package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/aws/aws-lambda-go/events"
)

func (a *App) HandleLambda(_ context.Context, event events.APIGatewayV2HTTPRequest) (events.APIGatewayV2HTTPResponse, error) {
	body := event.Body
	if event.IsBase64Encoded {
		decoded, err := base64.StdEncoding.DecodeString(event.Body)
		if err != nil {
			return events.APIGatewayV2HTTPResponse{
				StatusCode: http.StatusBadRequest,
				Headers: map[string]string{
					"Content-Type": "application/json; charset=utf-8",
				},
				Body: `{"error":{"code":"invalid_request","message":"request body must be valid base64"}}`,
			}, nil
		}
		body = string(decoded)
	}

	path := event.RawPath
	if path == "" {
		path = event.RequestContext.HTTP.Path
	}
	target := path
	if event.RawQueryString != "" {
		target += "?" + event.RawQueryString
	}

	req := httptest.NewRequest(event.RequestContext.HTTP.Method, target, strings.NewReader(body))
	for key, value := range event.Headers {
		req.Header.Set(key, value)
	}
	for _, cookie := range event.Cookies {
		req.Header.Add("Cookie", cookie)
	}
	if host := req.Header.Get("Host"); host != "" {
		req.Host = host
	}
	if sourceIP := strings.TrimSpace(event.RequestContext.HTTP.SourceIP); sourceIP != "" {
		req.RemoteAddr = sourceIP + ":0"
	}

	rec := httptest.NewRecorder()
	a.Routes().ServeHTTP(rec, req)

	result := rec.Result()
	headers := make(map[string]string, len(result.Header))
	cookies := make([]string, 0, len(result.Header.Values("Set-Cookie")))
	for key, values := range result.Header {
		if strings.EqualFold(key, "Set-Cookie") {
			cookies = append(cookies, values...)
			continue
		}
		headers[key] = strings.Join(values, ", ")
	}

	return events.APIGatewayV2HTTPResponse{
		StatusCode:      result.StatusCode,
		Headers:         headers,
		Cookies:         cookies,
		Body:            rec.Body.String(),
		IsBase64Encoded: false,
	}, nil
}
