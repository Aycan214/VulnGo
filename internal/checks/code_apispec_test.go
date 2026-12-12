package checks

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Aycan214/vulngo/internal/scanner"
)

func TestAPISpecVsCode(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"package.json": `{"dependencies":{"express":"^4"}}`,
		"openapi.yaml": `openapi: 3.0.3
info:
  title: Shop API
  version: "1"
servers:
  - url: https://shop.example.com/api
components:
  securitySchemes:
    bearer:
      type: http
      scheme: bearer
paths:
  /users:
    get:
      security:
        - bearer: []
      responses:
        "200":
          description: ok
    post:
      summary: create user
      responses:
        "201":
          description: created
  "/users/{id}":
    delete:
      security: []
      responses:
        "204":
          description: gone
  /orders:
    put:
      responses:
        "200":
          description: ok
  /auth/login:
    post:
      responses:
        "200":
          description: ok
  /legacy/report:
    get:
      responses:
        "200":
          description: ok
`,
		"src/server.js": `const express = require('express');
const app = express();
const router = express.Router();
router.get('/users', listUsers);
router.post('/users', createUser);
router.delete('/users/:id', deleteUser);
router.put('/orders', saveOrder);
router.post('/auth/login', login);
router.get('/admin/export', exportAll);
app.get('/health', (req, res) => res.send('ok'));
app.use('/api', router);
`,
	})
	got := byRule(runCode(t, dir, APISpec()))

	undoc := got["apispec.undocumented-route"]
	if len(undoc) != 1 || !strings.Contains(undoc[0].Evidence, "/admin/export") || undoc[0].Line != 9 {
		t.Errorf("undocumented: %+v", undoc)
	}
	stale := got["apispec.stale-path"]
	if len(stale) != 1 || !strings.Contains(stale[0].Evidence, "/legacy/report") || strings.Contains(stale[0].Evidence, "/users") {
		t.Errorf("stale: %+v", stale)
	}
	// POST /users and PUT /orders have no security; DELETE is public on
	// purpose (security: []) and login is anonymous by nature.
	var writes []string
	for _, f := range got["apispec.unauthenticated-write"] {
		writes = append(writes, f.Evidence)
	}
	joined := strings.Join(writes, " | ")
	if len(writes) != 2 || !strings.Contains(joined, "POST /users") || !strings.Contains(joined, "PUT /orders") {
		t.Errorf("unauthenticated writes: %v", writes)
	}
}

func TestAPISpecJSONAndNotApplicable(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"docs/swagger.json": `{"swagger": "2.0", "basePath": "/v1", "securityDefinitions": {"key": {"type": "apiKey"}}, "security": [{"key": []}],
  "paths": {"/items": {"get": {}, "post": {}}, "/items/{id}": {"get": {}}}}`,
		"main.go": `package main
func main() {
	r := gin.Default()
	r.GET("/v1/items", list)
	r.POST("/v1/items", create)
	r.GET("/v1/items/:id", get)
	r.GET("/v1/secret-dump", dump)
}
`,
	})
	got := byRule(runCode(t, dir, APISpec()))
	if u := got["apispec.undocumented-route"]; len(u) != 1 || !strings.Contains(u[0].Evidence, "GET /v1/secret-dump") {
		t.Errorf("undocumented: %+v", u)
	}
	if w := got["apispec.unauthenticated-write"]; len(w) != 0 {
		t.Errorf("a global security requirement covers every operation: %+v", w)
	}

	none := writeRepo(t, map[string]string{"main.go": "package main\nfunc main() {}\n"})
	target, err := scanner.NewCodeTarget(scanner.Options{Repo: none, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := APISpec().Run(context.Background(), target); !errors.Is(err, scanner.ErrNotApplicable) || !strings.Contains(err.Error(), "no OpenAPI") {
		t.Errorf("without a spec the check doesn't apply: %v", err)
	}
}
