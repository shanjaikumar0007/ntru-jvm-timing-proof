import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.ntru.NTRUKEMExtractor;
import org.bouncycastle.pqc.crypto.ntru.NTRUKEMGenerator;
import org.bouncycastle.pqc.crypto.ntru.NTRUKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.ntru.NTRUKeyPairGenerator;
import org.bouncycastle.pqc.crypto.ntru.NTRUParameters;
import org.bouncycastle.pqc.crypto.ntru.NTRUPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.ntru.NTRUPublicKeyParameters;
import org.bouncycastle.pqc.math.ntru.HPSPolynomial;
import org.bouncycastle.pqc.math.ntru.Polynomial;

public class NtruTimingHarness {
    private static final int N = 701;
    private static final int Q = 8192;
    private static final int WARMUP = 25000;
    private static final int BATCH = 64;
    private static volatile long sink = 0L;

    private static final class ResolvedMethod {
        final MethodHandle handle;
        final String signatureDesc;

        ResolvedMethod(MethodHandle handle, String signatureDesc) {
            this.handle = handle;
            this.signatureDesc = signatureDesc;
        }
    }

    public static void main(String[] args) throws Throwable {
        String bcVersion = args[0];
        String jitMode = args[1];
        String target = args[2];
        int launchId = Integer.parseInt(args[3]);
        int samples = Integer.parseInt(args[4]);
        String outFile = args[5];

        // Prefix-based resolution across Polynomial and HPSPolynomial (handles mod3 / mod3PhiN / modQ / modQPhiN)
        ResolvedMethod rmMod3 = resolvePolyMethod("mod3");
        ResolvedMethod rmModQ = resolvePolyMethod("modQ");
        MethodHandle mhMod3 = rmMod3.handle;
        MethodHandle mhModQ = rmModQ.handle;

        // 1. Fixed-seed KEM keypair & deterministic secret key extraction for KAT verification
        NTRUParameters params = NTRUParameters.ntruhps4096821;
        NTRUKeyPairGenerator kpg = new NTRUKeyPairGenerator();
        kpg.init(new NTRUKeyGenerationParameters(new FixedSeedRandom(0x123456789ABCDEF0L), params));
        AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
        NTRUPublicKeyParameters pubKey = (NTRUPublicKeyParameters) kp.getPublic();
        NTRUPrivateKeyParameters privKey = (NTRUPrivateKeyParameters) kp.getPrivate();

        // Alternate keypair for keyvar regime
        NTRUKeyPairGenerator kpgAlt = new NTRUKeyPairGenerator();
        kpgAlt.init(new NTRUKeyGenerationParameters(new FixedSeedRandom(0x0FEDCBA987654321L), params));
        AsymmetricCipherKeyPair kpAlt = kpgAlt.generateKeyPair();
        NTRUPrivateKeyParameters privKeyAlt = (NTRUPrivateKeyParameters) kpAlt.getPrivate();

        // Valid encapsulated capsule generated under pubKey
        NTRUKEMGenerator kemGen = new NTRUKEMGenerator(new FixedSeedRandom(0x5555AAAA11119999L));
        SecretWithEncapsulation encap = kemGen.generateEncapsulated(pubKey);
        byte[] validCapsule = encap.getEncapsulation();
        byte[] expectedSharedSecret = encap.getSecret();

        // Tampered capsule (triggers implicit-rejection branch)
        byte[] invalidCapsule = Arrays.copyOf(validCapsule, validCapsule.length);
        invalidCapsule[0] ^= 0x5A;
        invalidCapsule[invalidCapsule.length / 2] ^= (byte) 0xA5;

        if ("verify".equals(target)) {
            NTRUKEMExtractor extractor = new NTRUKEMExtractor(privKey);
            byte[] decapsValid = extractor.extractSecret(validCapsule);
            byte[] decapsInvalid = extractor.extractSecret(invalidCapsule);
            boolean matchValid = Arrays.equals(expectedSharedSecret, decapsValid);
            boolean rejectInvalid = !Arrays.equals(expectedSharedSecret, decapsInvalid);

            // Functional check on modQ and mod3 via MethodHandle
            HPSPolynomial testPoly = newHpsPoly();
            for (int i = 0; i < N; i++) {
                testPoly.coeffs[i] = (short) ((i * 37 - 4096) % 16384);
            }
            mhModQ.invokeExact((Polynomial) testPoly, Q);
            mhMod3.invokeExact((Polynomial) testPoly, Q);

            Files.write(Paths.get(outFile), validCapsule);
            String katHash = sha256Hex(expectedSharedSecret) + "_" + sha256Hex(decapsInvalid);
            System.out.println("VERSION=" + bcVersion + " MATCH_VALID=" + matchValid
                + " REJECT_INVALID=" + rejectInvalid
                + " MODQ_SIG=" + rmModQ.signatureDesc
                + " MOD3_SIG=" + rmMod3.signatureDesc
                + " KAT_SHA256=" + katHash);
            if (!matchValid || !rejectInvalid) {
                System.exit(2);
            }
            return;
        }

        if ("verify_interop".equals(target)) {
            byte[] externalCapsule = Files.readAllBytes(Paths.get(outFile));
            NTRUKEMExtractor extractor = new NTRUKEMExtractor(privKey);
            byte[] decapsExternal = extractor.extractSecret(externalCapsule);
            boolean interopOk = Arrays.equals(expectedSharedSecret, decapsExternal);
            System.out.println("VERSION=" + bcVersion + " INTEROP_OK=" + interopOk);
            if (!interopOk) {
                System.exit(3);
            }
            return;
        }

        if ("macro_probe".equals(target)) {
            HPSPolynomial pA = newHpsPoly();
            HPSPolynomial pB = newHpsPoly();
            Arrays.fill(pA.coeffs, (short) 1);
            Arrays.fill(pB.coeffs, (short) (Q - 1));
            long t0 = System.nanoTime();
            for (int i = 0; i < 20000; i++) {
                mhMod3.invokeExact((Polynomial) pA, Q);
                sink ^= pA.coeffs[0];
            }
            long tA = System.nanoTime() - t0;
            long t1 = System.nanoTime();
            for (int i = 0; i < 20000; i++) {
                mhMod3.invokeExact((Polynomial) pB, Q);
                sink ^= pB.coeffs[0];
            }
            long tB = System.nanoTime() - t1;
            System.out.println("MACRO_PROBE_NS classA=" + tA + " classB=" + tB + " sink=" + sink);
            return;
        }

        if ("printasm".equals(target)) {
            HPSPolynomial p = newHpsPoly();
            for (int i = 0; i < 60000; i++) {
                p.coeffs[i % N] = (short) ((i % 2 == 0) ? 1 : (Q - 1));
                mhModQ.invokeExact((Polynomial) p, Q);
                mhMod3.invokeExact((Polynomial) p, Q);
                sink ^= p.coeffs[i % N];
            }
            System.out.println("PRINTASM_DONE sink=" + sink);
            return;
        }

        // Pre-allocate input pools for Class A (low-weight/low-magnitude) vs Class B (high-magnitude/boundary)
        HPSPolynomial[] poolA = new HPSPolynomial[BATCH];
        HPSPolynomial[] poolB = new HPSPolynomial[BATCH];
        HPSPolynomial[] work = new HPSPolynomial[BATCH];
        byte[] bufA = new byte[BATCH * 64];
        byte[] bufB = new byte[BATCH * 64];
        SecureRandom rng = new SecureRandom();

        for (int b = 0; b < BATCH; b++) {
            poolA[b] = newHpsPoly();
            poolB[b] = newHpsPoly();
            work[b] = newHpsPoly();
            for (int i = 0; i < N; i++) {
                int r = rng.nextInt(3) - 1;
                poolA[b].coeffs[i] = (short) ((r < 0) ? (Q - 1) : r);
                poolB[b].coeffs[i] = (short) (Q - 1 - rng.nextInt(3));
            }
        }
        rng.nextBytes(bufA);
        for (int i = 0; i < bufB.length; i++) {
            bufB[i] = (byte) (0x80 | rng.nextInt(128));
        }

        NTRUKEMExtractor extA = new NTRUKEMExtractor(privKey);
        NTRUKEMExtractor extB = new NTRUKEMExtractor(privKeyAlt);

        // Warmup loop to stabilize C1/C2 compilation before timed measurements
        for (int w = 0; w < WARMUP; w++) {
            int idx = w & (BATCH - 1);
            System.arraycopy(poolA[idx].coeffs, 0, work[idx].coeffs, 0, N);
            mhModQ.invokeExact((Polynomial) work[idx], Q);
            mhMod3.invokeExact((Polynomial) work[idx], Q);
            if ((w & 15) == 0) {
                byte[] s = extA.extractSecret((w & 32) == 0 ? validCapsule : invalidCapsule);
                sink ^= s[0];
            }
            sink ^= work[idx].coeffs[0];
        }

        // Interleaved Class A / Class B batch measurements
        try (PrintWriter pw = new PrintWriter(new BufferedOutputStream(new FileOutputStream(outFile)))) {
            for (int s = 0; s < samples; s++) {
                long t0A = System.nanoTime();
                runBatch(target, mhModQ, mhMod3, poolA, work, bufA, extA, validCapsule);
                long dtA = System.nanoTime() - t0A;

                long t0B = System.nanoTime();
                runBatch(target, mhModQ, mhMod3, poolB, work, bufB,
                    "keyvar".equals(target) ? extB : extA,
                    "decaps".equals(target) ? invalidCapsule : validCapsule);
                long dtB = System.nanoTime() - t0B;

                pw.println(bcVersion + "," + jitMode + "," + target + "," + launchId + "," + s + ",A," + dtA);
                pw.println(bcVersion + "," + jitMode + "," + target + "," + launchId + "," + s + ",B," + dtB);
            }
        }
    }

    private static ResolvedMethod resolvePolyMethod(String prefix) throws Throwable {
        Class<?>[] candidates = new Class<?>[]{Polynomial.class, HPSPolynomial.class};
        List<String> available = new ArrayList<>();
        for (Class<?> cls : candidates) {
            for (Method m : cls.getDeclaredMethods()) {
                available.add(cls.getSimpleName() + "." + m.getName() + "(" + m.getParameterCount() + ")");
                if (m.getName().startsWith(prefix) && m.getReturnType() == void.class) {
                    int pc = m.getParameterCount();
                    if (pc == 0 || pc == 1) {
                        m.setAccessible(true);
                        MethodHandle mh = MethodHandles.lookup().unreflect(m);
                        if (pc == 0) {
                            mh = mh.asType(MethodType.methodType(void.class, Polynomial.class));
                            mh = MethodHandles.dropArguments(mh, 1, int.class);
                        } else {
                            mh = mh.asType(MethodType.methodType(void.class, Polynomial.class, int.class));
                        }
                        String desc = cls.getSimpleName() + "." + m.getName() + "("
                            + (pc == 0 ? "" : m.getParameterTypes()[0].getSimpleName()) + ")";
                        return new ResolvedMethod(mh, desc);
                    }
                }
            }
        }
        throw new NoSuchMethodException("Method starting with '" + prefix + "' not found. Available: " + available);
    }

    private static void runBatch(
            String target,
            MethodHandle mhModQ,
            MethodHandle mhMod3,
            HPSPolynomial[] pool,
            HPSPolynomial[] work,
            byte[] ctrlBuf,
            NTRUKEMExtractor ext,
            byte[] capsule) throws Throwable {
        if ("modQ".equals(target)) {
            for (int b = 0; b < BATCH; b++) {
                System.arraycopy(pool[b].coeffs, 0, work[b].coeffs, 0, N);
                mhModQ.invokeExact((Polynomial) work[b], Q);
                sink ^= work[b].coeffs[0];
            }
        } else if ("mod3".equals(target)) {
            for (int b = 0; b < BATCH; b++) {
                System.arraycopy(pool[b].coeffs, 0, work[b].coeffs, 0, N);
                mhMod3.invokeExact((Polynomial) work[b], Q);
                sink ^= work[b].coeffs[0];
            }
        } else if ("decaps".equals(target) || "keyvar".equals(target)) {
            for (int b = 0; b < 8; b++) {
                byte[] ss = ext.extractSecret(capsule);
                sink ^= ss[0];
            }
        } else if ("ctrl_neg".equals(target)) {
            int acc = 0;
            for (int i = 0; i < ctrlBuf.length; i++) {
                acc = (acc * 31) ^ (ctrlBuf[i] & 0xFF);
            }
            sink ^= acc;
        } else if ("ctrl_pos".equals(target)) {
            int acc = 0;
            for (int i = 0; i < ctrlBuf.length; i++) {
                int v = ctrlBuf[i] & 0xFF;
                if ((v & 0x80) != 0) {
                    acc += Integer.bitCount(v * 17 + 3);
                } else {
                    acc ^= (v >>> 1);
                }
            }
            sink ^= acc;
        }
    }

    private static HPSPolynomial newHpsPoly() throws Exception {
        for (Constructor<?> c : HPSPolynomial.class.getDeclaredConstructors()) {
            c.setAccessible(true);
            Class<?>[] pt = c.getParameterTypes();
            if (pt.length == 1 && pt[0] == int.class) {
                return (HPSPolynomial) c.newInstance(N);
            }
        }
        for (Constructor<?> c : HPSPolynomial.class.getDeclaredConstructors()) {
            c.setAccessible(true);
            Class<?>[] pt = c.getParameterTypes();
            if (pt.length == 1 && pt[0] == NTRUParameters.class) {
                return (HPSPolynomial) c.newInstance(NTRUParameters.ntruhps4096821);
            }
        }
        throw new IllegalStateException("No compatible HPSPolynomial constructor found");
    }

    private static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] d = md.digest(data);
        StringBuilder sb = new StringBuilder();
        for (byte b : d) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static final class FixedSeedRandom extends SecureRandom {
        private long state;

        FixedSeedRandom(long seed) {
            this.state = seed;
        }

        @Override
        public void nextBytes(byte[] bytes) {
            for (int i = 0; i < bytes.length; i++) {
                state ^= (state << 13);
                state ^= (state >>> 7);
                state ^= (state << 17);
                bytes[i] = (byte) state;
            }
        }
    }
}
