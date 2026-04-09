package main

import (
	"net/http"
	"strings"
)

func composeRoutes(webHandler http.Handler, apiHandler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/v1/") {
			apiHandler.ServeHTTP(w, r)
			return
		}

		webHandler.ServeHTTP(w, r)
	})
}
