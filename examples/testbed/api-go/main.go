// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

// G1 SQL injection through fmt.Sprintf
func userHandler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	q := fmt.Sprintf("SELECT name FROM users WHERE id = '%s'", id)
	rows, _ := db.Query(q)
	defer rows.Close()
}

// GS1 safe: placeholder
func userHandlerSafe(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT name FROM users WHERE id = $1", id)
	defer rows.Close()
}

// G2 command injection: the input is a shell script
func pingHandler(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}

// GT1 trap: no shell, ';' is only part of an argument
func pingNoShell(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	exec.Command("ping", "-c", "1", host).Run()
}

// G3 path traversal
func fileHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	data, _ := os.ReadFile("/srv/files/" + name)
	w.Write(data)
}

// GS2 safe: only the last element of the path
func fileHandlerSafe(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	data, _ := os.ReadFile("/srv/files/" + name)
	w.Write(data)
}

// G4 SSRF
func fetchHandler(w http.ResponseWriter, r *http.Request) {
	resp, _ := http.Get(r.URL.Query().Get("url"))
	defer resp.Body.Close()
}

// G5 open redirect
func goHandler(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}

// G6 reflected XSS
func helloHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>Hello %s</h1>", r.URL.Query().Get("name"))
}

// G7 index out of range (panic)
func slotHandler(w http.ResponseWriter, r *http.Request) {
	i, err := strconv.Atoi(r.URL.Query().Get("i"))
	if err != nil {
		return
	}
	slots := make([]int, 8)
	fmt.Fprint(w, slots[i])
}

// GS3 safe: bounds checked
func slotHandlerSafe(w http.ResponseWriter, r *http.Request) {
	i, err := strconv.Atoi(r.URL.Query().Get("i"))
	if err != nil || i < 0 || i >= 8 {
		return
	}
	slots := make([]int, 8)
	fmt.Fprint(w, slots[i])
}

// G8 division by zero (panic)
func splitHandler(c *gin.Context) {
	total, _ := strconv.Atoi(c.Query("total"))
	parts, _ := strconv.Atoi(c.Query("parts"))
	c.JSON(200, total/parts)
}

func deleteProject(id string) {
	db.Exec("DELETE FROM projects WHERE id = $1", id)
}

// GS4 protected: admin group with an auth middleware
func adminDelete(c *gin.Context) {
	deleteProject(c.Param("id"))
}

// G9 missing authorization: the same deletion outside the admin group
func publicDelete(c *gin.Context) {
	deleteProject(c.Param("id"))
}

func main() {
	http.HandleFunc("/user", userHandler)
	http.HandleFunc("/user2", userHandlerSafe)
	http.HandleFunc("/ping", pingHandler)
	http.HandleFunc("/ping2", pingNoShell)
	http.HandleFunc("/file", fileHandler)
	http.HandleFunc("/file2", fileHandlerSafe)
	http.HandleFunc("/fetch", fetchHandler)
	http.HandleFunc("/go", goHandler)
	http.HandleFunc("/hello", helloHandler)
	http.HandleFunc("/slot", slotHandler)
	http.HandleFunc("/slot2", slotHandlerSafe)

	r := gin.Default()
	r.GET("/split", splitHandler)
	admin := r.Group("/admin", AuthRequired())
	admin.DELETE("/projects/:id", adminDelete)
	r.DELETE("/projects/:id", publicDelete)
	r.Run()
}
