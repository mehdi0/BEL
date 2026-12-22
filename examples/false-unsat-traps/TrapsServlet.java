// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
// Anti false-UNSAT suite, Java servlets: arrays of parameters, printf arguments, "+" on unknown types.
package com.acme;

import java.io.*;
import java.util.*;
import javax.servlet.http.*;

public class TrapsServlet extends HttpServlet {
    // T28 the first of several values is a whole string, not one character
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        InputStream in = new FileInputStream("/srv/files/" + request.getParameterValues("name")[0]);
    }

    // T29 every argument of printf reaches the page, not only the first one (here, the locale)
    public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        Object[] args = {"a", request.getParameter("name")};
        response.setContentType("text/html");
        response.getWriter().printf(Locale.US, "<p>%1$s and %2$s</p>", args);
    }

    // T30 the type of Config.DIR is not in this file: "+" may join strings, not only add numbers
    public void doPut(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String[] values = request.getParameterMap().get("name");
        InputStream in = new FileInputStream(Config.DIR + values[0]);
    }

    // S25 safe: a constant format, and the client's value is escaped before it is printed
    public void doDelete(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html");
        response.getWriter().printf(Locale.US, "<p>%s</p>", HtmlUtils.htmlEscape(request.getParameter("name")));
    }
}
