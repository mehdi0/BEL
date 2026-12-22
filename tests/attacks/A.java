import javax.naming.*;
@RestController
class A {
  @GetMapping("/a") String a(@RequestParam String u, HttpServletRequest request, HttpServletResponse response) throws Exception {
    javax.naming.directory.DirContext ctx2 = ds.getDirContext();
    ctx2.search("dc=x", "(uid=" + u + ")", new SearchControls());   // V90
    XPath xp = f.newXPath();
    xp.evaluate("/Employees/Employee[@id='" + u + "']", doc);   // V643
    new InitialContext().lookup(u);   // V74
    Class.forName(u);   // V470
    ExpressionParser p = new SpelExpressionParser();
    p.parseExpression(u);   // V917
    Cookie c = new Cookie("a", "b");
    c.setSecure(false);   // V614
    new ProcessBuilder("git", "clone", u).start();   // V88
    Runtime.getRuntime().exec("git clone " + u);   // V88
    request.getSession().setAttribute("x", u);   // A501
    return "x";
  }
  @GetMapping("/ok") String ok(@RequestParam String u) throws Exception {
    if (!u.equals("a.B") && !u.equals("a.C")) return "no";
    Class.forName(u);   // OK
    Cookie c = new Cookie("a", "b");
    c.setSecure(true);   // OK
    return "x";
  }
  @PostMapping("/zip") void zip(InputStream in) throws Exception {
    ZipInputStream z = new ZipInputStream(in);
    ZipEntry e;
    while ((e = z.getNextEntry()) != null) {
      File f = new File("/data", e.getName());
      FileOutputStream o = new FileOutputStream(f);   // V22
    }
  }
  @Tool(description = "x") String tool(String cmd) throws Exception {
    Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});   // V78
    return "";
  }
  @GetMapping("/prog") void prog(@RequestParam String p) throws Exception {
    String cmd = "";
    if (System.getProperty("os.name").contains("Windows")) cmd = "cmd.exe /c ";
    Runtime.getRuntime().exec(cmd + p);   // V78
    Runtime.getRuntime().exec("/opt/tools/run " + p);   // OK
  }
  @PostMapping("/up") void up(@RequestParam MultipartFile file) throws Exception {
    file.transferTo(new File("/srv/www/" + file.getOriginalFilename()));   // V434
  }
}
