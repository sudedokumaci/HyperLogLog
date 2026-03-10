import java.util.BitSet;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class HyperLogLog {
    private final int p; // Hassasiyet (2^p kova)
    private final int m; // Kova sayısı
    private final double alpha;
    private final byte[] registers;

    public HyperLogLog(int p) {
        if (p < 4 || p > 16) {
            throw new IllegalArgumentException("p değeri 4 ile 16 arasında olmalıdır.");
        }
        this.p = p;
        this.m = 1 << p;
        this.registers = new byte[m];

        // Alfa_m sabitinin belirlenmesi
        if (m == 16)      this.alpha = 0.673;
        else if (m == 32) this.alpha = 0.697;
        else if (m == 64) this.alpha = 0.709;
        else              this.alpha = 0.7213 / (1 + 1.079 / m);
    }

    /**
     * Veriyi hashler ve ilgili kovadaki register'ı günceller.
     */
    public void add(Object item) {
        long hash = hash64(item.toString());

        // İlk p bit kova indeksi için kullanılır
        int index = (int) (hash >>> (64 - p));

        // Geri kalan bitlerdeki ilk '1' bitinin konumunu (rho) bulma
        long w = hash << p;
        int zeroCount = Long.numberOfLeadingZeros(w | (1L << (p - 1))) + 1;

        // Mevcut değerden büyükse güncelle
        if (zeroCount > registers[index]) {
            registers[index] = (byte) zeroCount;
        }
    }

    /**
     * Harmonik ortalama ve düzeltme faktörlerini kullanarak tahmini hesaplar.
     */
    public long count() {
        double sum = 0;
        int emptyBuckets = 0;

        for (byte val : registers) {
            sum += Math.pow(2, -val);
            if (val == 0) emptyBuckets++;
        }

        double estimate = alpha * m * m * (1.0 / sum);

        // Küçük veri seti düzeltmesi (Linear Counting)
        if (estimate <= 2.5 * m) {
            if (emptyBuckets > 0) {
                estimate = m * Math.log((double) m / emptyBuckets);
            }
        }
        // Büyük veri seti düzeltmesi (64-bit hash için genellikle limit dışıdır)
        else if (estimate > (1.0 / 30.0) * Math.pow(2, 64)) {
            estimate = -Math.pow(2, 64) * Math.log(1.0 - (estimate / Math.pow(2, 64)));
        }

        return Math.round(estimate);
    }

    /**
     * İki HLL yapısını birleştirir (Union işlemi).
     */
    public void merge(HyperLogLog other) {
        if (this.p != other.p) {
            throw new IllegalArgumentException("Kova sayıları (p) uyuşmuyor!");
        }
        for (int i = 0; i < m; i++) {
            this.registers[i] = (byte) Math.max(this.registers[i], other.registers[i]);
        }
    }

    /**
     * Basit bir 64-bit hash fonksiyonu (SHA-256'dan türetilmiştir).
     */
    private long hash64(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] array = md.digest(input.getBytes(StandardCharsets.UTF_8));
            long hash = 0;
            for (int i = 0; i < 8; i++) {
                hash = (hash << 8) | (array[i] & 0xFF);
            }
            return hash;
        } catch (NoSuchAlgorithmException e) {
            return input.hashCode(); // Fallback
        }
    }

    // Test ve Kullanım Örneği
    public static void main(String[] args) {
        HyperLogLog hll1 = new HyperLogLog(12); // 2^12 = 4096 kova
        HyperLogLog hll2 = new HyperLogLog(12);

        // Birinci veri setini ekle (0-10,000)
        for (int i = 0; i < 10000; i++) {
            hll1.add("user_" + i);
        }

        // İkinci veri setini ekle (5,000-15,000) - Kesişim var
        for (int i = 5000; i < 15000; i++) {
            hll2.add("user_" + i);
        }

        System.out.println("HLL 1 Tahmini: " + hll1.count());
        System.out.println("HLL 2 Tahmini: " + hll2.count());

        // Birleştirme işlemi
        hll1.merge(hll2);
        System.out.println("Birleştirilmiş HLL Tahmini (Toplam 15.000 beklenen): " + hll1.count());
    }
}