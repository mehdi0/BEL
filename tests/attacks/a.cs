public class XController : Controller {
  [HttpGet("a")] public IActionResult A(string u) {
    var s = new DirectorySearcher(entry, "(uid=" + u + ")");   // V90
    doc.SelectSingleNode("//a[@b='" + u + "']");   // V643
    Type.GetType(u);   // V470
    Process.Start("git", "clone " + u);   // V88
    foreach (var entry in archive.Entries) {
      File.WriteAllText(Path.Combine("/data", entry.FullName), "x");   // V22
    }
    return Ok();
  }
  [McpServerTool] public static string T(string cmd) { Process.Start("sh", "-c " + cmd); return ""; }   // V78
}
