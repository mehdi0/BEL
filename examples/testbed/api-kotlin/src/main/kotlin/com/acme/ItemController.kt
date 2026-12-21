// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
package com.acme

import java.io.File
import java.net.URL
import javax.servlet.http.HttpServletResponse
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*
import org.springframework.web.util.HtmlUtils

@RestController
@RequestMapping("/kt")
class ItemController(private val jdbc: JdbcTemplate, private val repo: ItemRepository) {

    // K1 SQL injection: string template inside the query
    @GetMapping("/search")
    fun search(@RequestParam name: String): List<Map<String, Any>> {
        return jdbc.queryForList("SELECT * FROM items WHERE name = '$name'")
    }

    // KS1 safe: placeholder with a bound value
    @GetMapping("/search2")
    fun searchSafe(@RequestParam name: String): List<Map<String, Any>> =
        jdbc.queryForList("SELECT * FROM items WHERE name = ?", name)

    // K2 command injection: the input is a shell script
    @GetMapping("/ping")
    fun ping(@RequestParam host: String): String {
        Runtime.getRuntime().exec(arrayOf("sh", "-c", "ping -c 1 $host"))
        return "ok"
    }

    // KT1 trap: ProcessBuilder with an argument list starts no shell
    @GetMapping("/ping2")
    fun pingNoShell(@RequestParam host: String): String {
        ProcessBuilder("ping", "-c", "1", host).start()
        return "ok"
    }

    // K3 path traversal
    @GetMapping("/file")
    fun file(@RequestParam name: String): String = File("/srv/files/${name}").readText()

    // KS2 safe: ".." rejected before the read
    @GetMapping("/file2")
    fun fileSafe(@RequestParam name: String): String {
        if (name.contains("..")) {
            throw IllegalArgumentException("bad file name")
        }
        return File("/srv/files/$name").readText()
    }

    // K4 SSRF
    @GetMapping("/fetch")
    fun fetch(@RequestParam url: String): String = URL(url).readText()

    // KT2 trap: the host is fixed, the user only chooses the path
    @GetMapping("/fetch2")
    fun fetchFixed(@RequestParam path: String): String = URL("https://api.example.com/v1/$path").readText()

    // K5 index out of bounds
    @GetMapping("/slot")
    fun slot(@RequestParam i: Int): Int {
        val slots = IntArray(8)
        return slots[i]
    }

    // KS3 safe: bounds checked
    @GetMapping("/slot2")
    fun slotSafe(@RequestParam i: Int): Int {
        val slots = IntArray(8)
        if (i < 0 || i >= slots.size) return -1
        return slots[i]
    }

    // K6 division by zero
    @GetMapping("/avg")
    fun avg(@RequestParam total: Int, @RequestParam count: Int): Int = total / count

    // KS4 safe: zero divisor handled by `when`
    @GetMapping("/avg2")
    fun avgSafe(@RequestParam total: Int, @RequestParam count: Int): Int =
        when (count) {
            0 -> 0
            else -> total / count
        }

    // K7 missing authorization: the admin twin below is protected
    @DeleteMapping("/{id}")
    fun deleteItem(@PathVariable id: Long) {
        repo.deleteById(id)
    }

    // KS5 the protected twin
    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/admin/{id}")
    fun deleteItemAdmin(@PathVariable id: Long) {
        repo.deleteById(id)
    }

    // K8 open redirect
    @GetMapping("/go")
    fun go(@RequestParam next: String, response: HttpServletResponse) {
        response.sendRedirect(next)
    }

    // KT3 trap: fixed local target, the input is only a query value
    @GetMapping("/go2")
    fun goLocal(@RequestParam msg: String, response: HttpServletResponse) {
        response.sendRedirect("/home?msg=$msg")
    }

    // K9 reflected XSS
    @GetMapping("/hello")
    fun hello(@RequestParam name: String, response: HttpServletResponse) {
        response.writer.write("<h1>Hello $name</h1>")
    }

    // KS6 safe: HTML-escaped
    @GetMapping("/hello2")
    fun helloSafe(@RequestParam name: String, response: HttpServletResponse) {
        response.writer.write("<h1>Hello " + HtmlUtils.htmlEscape(name) + "</h1>")
    }
}
