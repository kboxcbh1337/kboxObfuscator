public final class DiffApp {
    static int dense(int k) { switch (k) { case 0:return 10; case 1:return 11; case 2:return 12; case 3:return 13; default:return -1; } }
    static int sparse(int k) { switch (k) { case -1000:return 7; case 13:return 8; case 999999:return 9; default:return 0; } }
    static int grid(int r,int c){ int[][] g=new int[r][c]; int s=0; for(int i=0;i<r;i++) for(int j=0;j<c;j++){g[i][j]=i+j; s+=g[i][j];} return s;}
    static String norm(String a){return a.trim().toLowerCase();}
    public static void main(String[] a){
        StringBuilder b=new StringBuilder();
        for(int k=-1;k<5;k++) b.append(dense(k)).append(",");
        b.append("|");
        b.append(sparse(-1000)).append(",").append(sparse(13)).append(",").append(sparse(999999)).append(",").append(sparse(5));
        b.append("|").append(grid(3,4)).append(",").append(grid(0,5));
        b.append("|").append(norm("  HeLLo "));
        System.out.println(b);
    }
}