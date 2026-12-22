@RestController class A {
  @PostMapping("/a") String add(@RequestParam String t) { jdbcTemplate.update("INSERT INTO notes (body) VALUES (?)", t); return "ok"; }
  @GetMapping("/a") void list(HttpServletResponse response) throws Exception {
    ResultSet rs = stmt.executeQuery("SELECT body FROM notes");
    while (rs.next()) { response.getWriter().println("<p>" + rs.getString("body") + "</p>"); }
  }
}
