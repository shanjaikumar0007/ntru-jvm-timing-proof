import java.io.*;
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import org.bouncycastle.pqc.crypto.ntru.*;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;

public class NtruTimingHarness {
    private static final int WARMUP = 15_000;
    private static final int BANK_SIZE = 256;
    private static final int N = 509; // ntruhps2048509

    public static void main(String[] args) throws Throwable {
        String version = args[0];     // "1.85", "1.86", or "1.85-helpers-only"
        String mode = args[1];        // "INT", "C1", "TIERED", "C2"
        String target = args[2];      // "modQ", "mod3", "decaps", "keyvar", "ctrl_neg", "ctrl_pos", "verify", "verify_interop", "macro_probe", "printasm"
        int launchId = Integer.parseInt(args[3]);
        int samples = Integer.parseInt(args[4]);
        String outCsv = args[5];

        NTRUParameters params = NTRUParameters.ntruhps2048509;

        NTRUKeyPairGenerator kpg = new NTRUKeyPairGenerator();
        kpg.init(new NTRUKeyGenerationParameters(deterministicRandom(100L), params));
        AsymmetricCipherKeyPair kp1 = kpg.generateKeyPair();
        NTRUPrivateKeyParameters privKey1 = (NTRUPrivateKeyParameters) kp1.getPrivate();
        NTRUPublicKeyParameters pubKey1 = (NTRUPublicKeyParameters) kp1.getPublic();

        // Second independent keypair for Definition 1 key-varying evaluation
        NTRUKeyPairGenerator kpg2 = new NTRUKeyPairGenerator();
        kpg2.init(new NTRUKeyGenerationParameters(deterministicRandom(101L), params));
        AsymmetricCipherKeyPair kp2 = kpg2.generateKeyPair();
        NTRUPrivateKeyParameters privKey2 = (NTRUPrivateKeyParameters) kp2.getPrivate();

        NTRUKEMGenerator kemGen = new NTRUKEMGenerator(deterministicRandom(200L));
        NTRUKEMExtractor kemExt1 = new NTRUKEMExtractor(privKey1);
        NTRUKEMExtractor kemExt2 = new NTRUKEMExtractor(privKey2);

        // 1. Functional regression + deterministic KAT digest + cross-version capsule dump
        if (target.equals("verify")) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (int t = 0; t < 100; t++) {
                NTRUKeyPairGenerator trialKpg = new NTRUKeyPairGenerator();
                trialKpg.init(new NTRUKeyGenerationParameters(deterministicRandom(1000L + t), params));
                AsymmetricCipherKeyPair trialKp = trialKpg.generateKeyPair();
                NTRUKEMGenerator trialGen = new NTRUKEMGenerator(deterministicRandom(2000L + t));
                NTRUKEMExtractor trialExt = new NTRUKEMExtractor((NTRUPrivateKeyParameters) trialKp.getPrivate());

                SecretWithEncapsulation enc = trialGen.generateEncapsulated((NTRUPublicKeyParameters) trialKp.getPublic());
                byte[] dec = trialExt.extractSecret(enc.getEncapsulation());
                if (!Arrays.equals(enc.getSecret(), dec)) {
                    throw new AssertionError("KEM round-trip mismatch at trial " + t);
                }
                md.update(enc.getEncapsulation());
                md.update(dec);
            }
            SecretWithEncapsulation interopEnc = kemGen.generateEncapsulated(pubKey1);
            try (DataOutputStream dos = new DataOutputStream(new FileOutputStream(outCsv))) {
                byte[] skBytes = privKey1.getEncoded();
                byte[] ctBytes = interopEnc.getEncapsulation();
                byte[] ssBytes = interopEnc.getSecret();
                dos.writeInt(skBytes.length); dos.write(skBytes);
                dos.writeInt(ctBytes.length); dos.write(ctBytes);
                dos.writeInt(ssBytes.length); dos.write(ssBytes);
            }
            System.out.println("VERIFIED_OK:" + version + ":KAT_SHA256=" + bytesToHex(md.digest()));
            return;
        }

        if (target.equals("verify_interop")) {
            try (DataInputStream dis = new DataInputStream(new FileInputStream(outCsv))) {
                byte[] skBytes = new byte[dis.readInt()]; dis.readFully(skBytes);
                byte[] ctBytes = new byte[dis.readInt()]; dis.readFully(ctBytes);
                byte[] expectedSs = new byte[dis.readInt()]; dis.readFully(expectedSs);
                NTRUPrivateKeyParameters loadedSk = new NTRUPrivateKeyParameters(params, skBytes);
                byte[] actualSs = new NTRUKEMExtractor(loadedSk).extractSecret(ctBytes);
                if (!Arrays.equals(expectedSs, actualSs)) {
                    throw new AssertionError("Cross-version interoperability failed for " + version);
                }
            }
            System.out.println("INTEROP_OK:" + version);
            return;
        }

        // Instantiate concrete HPSPolynomial via internal NTRUParameterSet
        Field paramSetField = NTRUParameters.class.getDeclaredField("parameterSet");
        paramSetField.setAccessible(true);
        Object paramSet = paramSetField.get(params);

        Class<?> hpsPolyClass = Class.forName("org.bouncycastle.pqc.math.ntru.HPSPolynomial");
        Class<?> polyClass = Class.forName("org.bouncycastle.pqc.math.ntru.Polynomial");
        Constructor<?> hpsCtor = hpsPolyClass.getDeclaredConstructor(paramSet.getClass().getSuperclass());
        hpsCtor.setAccessible(true);
        Object polyObj = hpsCtor.newInstance(paramSet);

        Field coeffsField = polyClass.getDeclaredField("coeffs");
        coeffsField.setAccessible(true);

        MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(polyClass, MethodHandles.lookup());
        MethodHandle rawModQ;
        boolean modQHasIntArg = false;
        try {
            rawModQ = lookup.findVirtual(polyClass, "modQ", MethodType.methodType(void.class));
        } catch (NoSuchMethodException e) {
            rawModQ = lookup.findVirtual(polyClass, "modQ", MethodType.methodType(void.class, int.class));
            modQHasIntArg = true;
        }
        MethodHandle modQNoArg = modQHasIntArg ? null : rawModQ.asType(MethodType.methodType(void.class, Object.class));
        MethodHandle modQIntArg = modQHasIntArg ? rawModQ.asType(MethodType.methodType(void.class, Object.class, int.class)) : null;
        MethodHandle mod3Exact = lookup.findVirtual(polyClass, "mod3", MethodType.methodType(void.class))
                                       .asType(MethodType.methodType(void.class, Object.class));

        // Bank of 256 distinct, independently sampled operand arrays per class
        Random rng = new Random(1000L + launchId);
        short[][] bankD0 = new short[BANK_SIZE][N];
        short[][] bankD1 = new short[BANK_SIZE][N];
        for (int b = 0; b < BANK_SIZE; b++) {
            for (int i = 0; i < N; i++) {
                bankD0[b][i] = (short) rng.nextInt(3);
                bankD1[b][i] = (short) (16384 + rng.nextInt(49152));
            }
        }

        // Bank of 256 distinct macro ciphertexts
        byte[][] ctBankD0 = new byte[BANK_SIZE][];
        byte[][] ctBankD1 = new byte[BANK_SIZE][];
        for (int b = 0; b < BANK_SIZE; b++) {
            ctBankD0[b] = kemGen.generateEncapsulated(pubKey1).getEncapsulation();
            ctBankD1[b] = new byte[ctBankD0[b].length];
            for (int j = 0; j < ctBankD1[b].length; j++) {
                ctBankD1[b][j] = (byte) (0x80 + rng.nextInt(0x80));
            }
        }

        if (target.equals("macro_probe")) {
            Method unpackMethod = polyClass.getDeclaredMethod("Rq_from_bytes", byte[].class);
            unpackMethod.setAccessible(true);
            Object probePoly = hpsCtor.newInstance(paramSet);
            long minD0 = Long.MAX_VALUE, maxD0 = Long.MIN_VALUE, sumD0 = 0;
            long minD1 = Long.MAX_VALUE, maxD1 = Long.MIN_VALUE, sumD1 = 0;
            for (int b = 0; b < BANK_SIZE; b++) {
                unpackMethod.invoke(probePoly, (Object) ctBankD0[b]);
                short[] c0 = (short[]) coeffsField.get(probePoly);
                for (short v : c0) {
                    int u = v & 0xFFFF;
                    if (u < minD0) minD0 = u;
                    if (u > maxD0) maxD0 = u;
                    sumD0 += u;
                }
                unpackMethod.invoke(probePoly, (Object) ctBankD1[b]);
                short[] c1 = (short[]) coeffsField.get(probePoly);
                for (short v : c1) {
                    int u = v & 0xFFFF;
                    if (u < minD1) minD1 = u;
                    if (u > maxD1) maxD1 = u;
                    sumD1 += u;
                }
            }
            System.out.printf("MACRO_PROBE:D0[min=%d,max=%d,mean=%.1f]:D1[min=%d,max=%d,mean=%.1f]%n",
                    minD0, maxD0, (double) sumD0 / (BANK_SIZE * N),
                    minD1, maxD1, (double) sumD1 / (BANK_SIZE * N));
            return;
        }

        if (target.equals("printasm")) {
            for (int i = 0; i < 30_000; i++) {
                coeffsField.set(polyObj, bankD0[i & 255].clone());
                if (modQHasIntArg) modQIntArg.invokeExact(polyObj, 2048); else modQNoArg.invokeExact(polyObj);
                coeffsField.set(polyObj, bankD1[i & 255].clone());
                mod3Exact.invokeExact(polyObj);
            }
            return;
        }

        // Warm-up phase (outside measurement window)
        for (int i = 0; i < WARMUP; i++) {
            int idx = i & 255;
            if (target.equals("decaps")) {
                kemExt1.extractSecret(((i % 2 == 0) ? ctBankD0[idx] : ctBankD1[idx]).clone());
            } else if (target.equals("keyvar")) {
                ((i % 2 == 0) ? kemExt1 : kemExt2).extractSecret(ctBankD0[idx].clone());
            } else if (target.startsWith("ctrl_")) {
                runSyntheticControl(bankD0[idx], target.equals("ctrl_pos") && (i % 2 == 1));
            } else {
                coeffsField.set(polyObj, ((i % 2 == 0) ? bankD0[idx] : bankD1[idx]).clone());
                if (target.equals("modQ")) {
                    if (modQHasIntArg) modQIntArg.invokeExact(polyObj, 2048); else modQNoArg.invokeExact(polyObj);
                } else {
                    mod3Exact.invokeExact(polyObj);
                }
            }
        }

        // Randomized interleaved measurement phase (array restoration strictly OUTSIDE System.nanoTime)
        try (PrintWriter pw = new PrintWriter(new FileWriter(outCsv, true))) {
            for (int i = 0; i < samples; i++) {
                int idx = i & 255;
                boolean d0First = rng.nextBoolean();
                long dt0 = 0, dt1 = 0;

                for (int step = 0; step < 2; step++) {
                    boolean runD0 = (step == 0) ? d0First : !d0First;
                    if (target.equals("decaps")) {
                        byte[] in = (runD0 ? ctBankD0[idx] : ctBankD1[idx]).clone();
                        long t0 = System.nanoTime();
                        kemExt1.extractSecret(in);
                        long dt = System.nanoTime() - t0;
                        if (runD0) dt0 = dt; else dt1 = dt;
                    } else if (target.equals("keyvar")) {
                        byte[] in = ctBankD0[idx].clone();
                        NTRUKEMExtractor ext = runD0 ? kemExt1 : kemExt2;
                        long t0 = System.nanoTime();
                        ext.extractSecret(in);
                        long dt = System.nanoTime() - t0;
                        if (runD0) dt0 = dt; else dt1 = dt;
                    } else if (target.startsWith("ctrl_")) {
                        short[] in = (runD0 ? bankD0[idx] : bankD1[idx]).clone();
                        boolean delay = target.equals("ctrl_pos") && !runD0;
                        long t0 = System.nanoTime();
                        runSyntheticControl(in, delay);
                        long dt = System.nanoTime() - t0;
                        if (runD0) dt0 = dt; else dt1 = dt;
                    } else {
                        short[] in = (runD0 ? bankD0[idx] : bankD1[idx]).clone();
                        coeffsField.set(polyObj, in);
                        if (target.equals("modQ")) {
                            if (modQHasIntArg) {
                                long t0 = System.nanoTime();
                                modQIntArg.invokeExact(polyObj, 2048);
                                long dt = System.nanoTime() - t0;
                                if (runD0) dt0 = dt; else dt1 = dt;
                            } else {
                                long t0 = System.nanoTime();
                                modQNoArg.invokeExact(polyObj);
                                long dt = System.nanoTime() - t0;
                                if (runD0) dt0 = dt; else dt1 = dt;
                            }
                        } else {
                            long t0 = System.nanoTime();
                            mod3Exact.invokeExact(polyObj);
                            long dt = System.nanoTime() - t0;
                            if (runD0) dt0 = dt; else dt1 = dt;
                        }
                    }
                }
                pw.printf("%s,%s,%s,%d,%d,%d,%d%n", version, mode, target, launchId, i, dt0, dt1);
            }
        }
    }

    private static SecureRandom deterministicRandom(long seed) {
        Random r = new Random(seed);
        return new SecureRandom() {
            @Override public void nextBytes(byte[] bytes) { r.nextBytes(bytes); }
            @Override public int nextInt() { return r.nextInt(); }
            @Override public int nextInt(int bound) { return r.nextInt(bound); }
        };
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private static int sink;
    private static void runSyntheticControl(short[] arr, boolean addDelay) {
        int acc = 0;
        for (int i = 0; i < arr.length; i++) acc ^= arr[i];
        if (addDelay) {
            for (int j = 1; j <= 64; j++) acc += (arr[j] * 17) / j;
        }
        sink ^= acc;
    }
}
