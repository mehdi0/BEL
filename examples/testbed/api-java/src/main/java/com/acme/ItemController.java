// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
package com.acme;

import java.io.*;
import java.sql.*;
import java.net.URL;
import java.nio.file.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.jdbc.core.JdbcTemplate;

@RestController
@RequestMapping("/items")
public class ItemController {
    private JdbcTemplate jdbc;
    private Connection conn;
    private ItemRepository repo;

    // J1 SQL injection (string concatenation)
    @GetMapping("/search")
    public String search(@RequestParam String name) throws Exception {
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM items WHERE name = '" + name + "'");
        return rs.toString();
    }

    // JS1 safe: parameterised query
    @GetMapping("/search2")
    public String searchSafe(@RequestParam String name) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM items WHERE name = ?");
        ps.setString(1, name);
        return ps.executeQuery().toString();
    }

    // J2 command injection
    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws Exception {
        Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping -c 1 " + host});
        return "ok";
    }

    // JT1 trap: exec(String) splits on spaces and starts no shell, so ';id' is not a command injection
    @GetMapping("/ping2")
    public String pingNoShell(@RequestParam String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }

    // J3 path traversal
    @GetMapping("/file")
    public String file(@RequestParam String name) throws Exception {
        return new String(Files.readAllBytes(Paths.get("/srv/files/" + name)));
    }

    // JS2 safe: name reduced to its last component
    @GetMapping("/file2")
    public String fileSafe(@RequestParam String name) throws Exception {
        String base = new File(name).getName();
        return new String(Files.readAllBytes(Paths.get("/srv/files/" + base)));
    }

    // J4 SSRF
    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        return new URL(url).openStream().toString();
    }

    // J5 unsafe deserialization
    @PostMapping("/import")
    public String importData(@RequestBody byte[] data) throws Exception {
        ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data));
        return in.readObject().toString();
    }

    // J6 array index out of bounds
    @GetMapping("/slot")
    public int slot(@RequestParam int i) {
        int[] slots = new int[8];
        return slots[i];
    }

    // JS3 safe: bounds checked
    @GetMapping("/slot2")
    public int slotSafe(@RequestParam int i) {
        int[] slots = new int[8];
        if (i < 0 || i >= 8) {
            return -1;
        }
        return slots[i];
    }

    // J7 division by zero
    @GetMapping("/avg")
    public int avg(@RequestParam int total, @RequestParam int count) {
        return total / count;
    }

    // J8 missing authorization: delete is admin-only elsewhere
    @DeleteMapping("/{id}")
    public void deleteItem(@PathVariable long id) {
        repo.deleteById(id);
    }

    // JS4 the protected twin
    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/admin/{id}")
    public void deleteItemAdmin(@PathVariable long id) {
        repo.deleteById(id);
    }

    // J9 open redirect (servlet API)
    @GetMapping("/go")
    public void go(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.sendRedirect(request.getParameter("next"));
    }

    // J10 reflected XSS
    @GetMapping("/hello")
    public void hello(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().write("<h1>Hello " + request.getParameter("name") + "</h1>");
    }
}
