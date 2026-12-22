package main
import ("os/exec";"net/http";"os";"github.com/mark3labs/mcp-go/mcp")
func h(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("u")
	exec.Command("git", "clone", u).Run() // V88
	exec.Command("git", "clone", "--", u).Run() // OK
	os.Setenv(u, "x") // V454
	ldap.NewSearchRequest("dc", 1, 1, 0, 0, false, "(uid=" + u + ")", nil, nil) // V90
}
func tool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	c := request.GetString("cmd", "")
	exec.Command("sh", "-c", c).Run() // V78
	exec.Command(c, "-v").Run() // V78
	return nil, nil
}
