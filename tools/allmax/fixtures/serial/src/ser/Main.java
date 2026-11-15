package ser;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;

public class Main {
    static class Payload implements Serializable {
        private static final long serialVersionUID = 1L;
        int id = 99;
        String name = "payload";
        long stamp = 123456789L;

        public String toString() {
            return id + ":" + name + ":" + stamp;
        }
    }

    public static void main(String[] args) throws Exception {
        Payload p = new Payload();
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(p);
        oos.close();
        byte[] data = bos.toByteArray();

        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
        Payload q = (Payload) ois.readObject();
        ois.close();

        System.out.println("ok serial bytes=" + data.length + " value=" + q);
    }
}
