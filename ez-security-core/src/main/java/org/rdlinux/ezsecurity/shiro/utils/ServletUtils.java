package org.rdlinux.ezsecurity.shiro.utils;

import org.rdlinux.ezsecurity.utils.Assert;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;

public class ServletUtils {
    /**
     * 重定向, 解决url带有hash路由时浏览器会处理错误的问题
     */
    public static void redirect(String redirectUrl, HttpServletRequest request, HttpServletResponse response) {
        Assert.notEmpty(redirectUrl, "RedirectUrl can not be null.");
        PrintWriter out = null;
        try {
            if (redirectUrl.contains("#")) {
                String xForwardedPrefix = request.getHeader("x-forwarded-prefix");
                if (xForwardedPrefix == null) {
                    xForwardedPrefix = "";
                }
                if (!redirectUrl.toLowerCase().startsWith("http")) {
                    redirectUrl = xForwardedPrefix + redirectUrl;
                }
                response.setHeader("Content-type", "text/html;charset=UTF-8");
                response.setCharacterEncoding("UTF-8");
                response.setContentType("text/html;charset=UTF-8");
                out = response.getWriter();
                out.println("<!DOCTYPE html>");
                out.println("<html>");
                out.println(" <head><meta http-equiv=Content-Type content=\"text/html; charset=utf-8\"><title>redirect</title></head>");
                out.println(" <body>");
                out.println("<script>window.location.href='" + redirectUrl + "'</script>");
                out.println(" </body>");
                out.println("</html>");
                out.flush();
                out.close();
            } else {
                response.sendRedirect(redirectUrl);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        } finally {
            if (out != null) {
                out.close();
            }
        }
    }

    /**
     * 返回html页面
     *
     * @param response response对象
     * @param html     html页面
     */
    public static void responseHtml(HttpServletResponse response, String html) {
        try (PrintWriter out = response.getWriter()) {
            out.println(html);
            out.flush();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}
