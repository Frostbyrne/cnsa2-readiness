// TLS 1.3 probe client for Java JSSE (SunJSSE).  java JavaClient.java PORT GROUP|- CAFILE verify|noverify
// GROUP is applied through the documented jdk.tls.namedGroups system property.
import javax.net.ssl.*; import java.io.*; import java.security.*; import java.security.cert.*;
public class JavaClient {
  public static void main(String[] a) throws Exception {
    if (!a[1].equals("-")) System.setProperty("jdk.tls.namedGroups", a[1]);
    System.out.println("JAVA " + System.getProperty("java.runtime.version"));
    TrustManager[] tms;
    if (a[3].equals("verify")) {
      KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(null, null);
      try (InputStream in = new FileInputStream(a[2])) { ks.setCertificateEntry("probe", CertificateFactory.getInstance("X.509").generateCertificate(in)); }
      TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX"); tmf.init(ks); tms = tmf.getTrustManagers();
    } else {
      tms = new TrustManager[]{ new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] c, String s) {} public void checkServerTrusted(X509Certificate[] c, String s) {}
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; } } };
    }
    try {
      SSLContext ctx = SSLContext.getInstance("TLSv1.3"); ctx.init(null, tms, null);
      try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket("127.0.0.1", Integer.parseInt(a[0]))) {
        s.setSoTimeout(10000); s.setEnabledProtocols(new String[]{"TLSv1.3"});
        SSLParameters p = s.getSSLParameters();
        try { String[] ng = (String[]) SSLParameters.class.getMethod("getNamedGroups").invoke(p); System.out.println("NAMED_GROUPS " + String.join(",", ng)); } catch (Exception e) {}
        s.startHandshake();
        System.out.println("HANDSHAKE_OK " + s.getSession().getProtocol());
        s.getOutputStream().write("GET / HTTP/1.0\r\n\r\n".getBytes()); s.getOutputStream().flush();
        System.out.println(new String(s.getInputStream().readAllBytes()));
      }
    } catch (Throwable e) {
      Throwable r = e; while (r.getCause() != null) r = r.getCause();
      if (r instanceof IllegalArgumentException && String.valueOf(r.getMessage()).contains("named groups")) {
        System.out.println("CLIENT_CONFIG_ERROR " + r); System.exit(3);
      }
      System.out.println("TLS_ERROR " + e + (r != e ? " / cause: " + r : "")); System.exit(2);
    }
  }
}
