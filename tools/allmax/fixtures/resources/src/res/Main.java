package res;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

public class Main {
    public static void main(String[] args) throws Exception {
        InputStream in = Main.class.getResourceAsStream("/data/conf.txt");
        if (in == null) {
            System.out.println("ok resource MISSING");
            return;
        }
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[512];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        in.close();
        String s = new String(bos.toByteArray(), "UTF-8").trim();
        int h = 0;
        for (int i = 0; i < s.length(); i++) h = h * 31 + s.charAt(i);
        System.out.println("ok resource " + s + " hash=" + h);
    }
}
