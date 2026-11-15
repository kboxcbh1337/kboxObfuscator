package conc;

import java.util.concurrent.atomic.AtomicInteger;

/** Concurrency fixture: threads, synchronized blocks, wait/notify. Monitors
 *  inside a rewritten body are a classic breakage point for control-flow and
 *  method-splitting passes. */
public class Main {
    static final Object LOCK = new Object();
    static int counter;
    static final StringBuilder SEQ = new StringBuilder();

    static class Worker implements Runnable {
        final int id;
        final AtomicInteger sum;

        Worker(int id, AtomicInteger sum) {
            this.id = id;
            this.sum = sum;
        }

        public void run() {
            int local = 0;
            for (int i = 0; i < 100; i++) local += i + id;
            sum.addAndGet(local);
            synchronized (LOCK) {
                counter += 1;
            }
        }
    }

    public static void main(String[] args) throws Exception {
        AtomicInteger sum = new AtomicInteger();
        Thread[] ts = new Thread[4];
        for (int i = 0; i < ts.length; i++) ts[i] = new Thread(new Worker(i, sum));
        for (Thread t : ts) t.start();
        for (Thread t : ts) t.join();

        final int[] turn = {0};
        Thread pinger = new Thread(() -> {
            synchronized (LOCK) {
                for (int i = 0; i < 3; i++) {
                    while (turn[0] != 0) {
                        try {
                            LOCK.wait();
                        } catch (InterruptedException e) {
                            return;
                        }
                    }
                    SEQ.append('P');
                    turn[0] = 1;
                    LOCK.notifyAll();
                }
            }
        });
        Thread ponger = new Thread(() -> {
            synchronized (LOCK) {
                for (int i = 0; i < 3; i++) {
                    while (turn[0] != 1) {
                        try {
                            LOCK.wait();
                        } catch (InterruptedException e) {
                            return;
                        }
                    }
                    SEQ.append('G');
                    turn[0] = 0;
                    LOCK.notifyAll();
                }
            }
        });
        pinger.start();
        ponger.start();
        pinger.join();
        ponger.join();

        System.out.println("sum=" + sum.get() + "|threads=" + counter + "|seq=" + SEQ);
    }
}
