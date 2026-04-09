package main

import (
	"net/http"

	"htpasswd-generator/internal/api"
)

func composeRoutes(webHandler http.Handler, apiHandler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) >= len(api.RoutePrefix) && r.URL.Path[:len(api.RoutePrefix)] == api.RoutePrefix {
			apiHandler.ServeHTTP(w, r)
			return
		}

		webHandler.ServeHTTP(w, r)
	})
}
