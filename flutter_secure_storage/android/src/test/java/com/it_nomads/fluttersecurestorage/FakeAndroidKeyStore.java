package com.it_nomads.fluttersecurestorage;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;

import java.io.InputStream;
import java.io.OutputStream;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyPairGeneratorSpi;
import java.security.KeyStoreException;
import java.security.KeyStoreSpi;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.KeyGeneratorSpi;
import javax.crypto.SecretKey;

/**
 * Stands in for the AndroidKeyStore provider, which Robolectric doesn't have. Keys are kept in
 * memory. Tests switch on the errors that a real key store can give.
 */
public final class FakeAndroidKeyStore {
    private static final String STORE = "AndroidKeyStore";
    private static final String CIPHERS = "AndroidKeyStoreBCWorkaround";
    private static final String AES_CIPHERS = "AndroidKeyStoreAes";

    static final Map<String, Object> KEYS = new HashMap<>();
    static boolean failAesKeyGeneration;
    static boolean failRsaKeyGeneration;
    /** The device is locked: a key that requires an unlocked device can't be used. */
    static boolean deviceLocked;
    /** The user has authenticated with the PIN: a key for biometrics only doesn't accept that. */
    static boolean authenticatedWithPin;
    /** Deleting a key fails, and the key stays. */
    static boolean failDelete;
    /** The key store is busy: getKey() fails for an AES key, although the key still exists. */
    static boolean failGetKey;
    /** How often an RSA key fails before it works again. */
    static int rsaErrors;
    /** Runs once, when an AES key is used after the authentication. */
    static Runnable duringAesUse;

    private FakeAndroidKeyStore() {
    }

    static void install() {
        uninstall();
        Security.addProvider(new TestProvider(STORE, Map.of(
                "KeyStore." + STORE, Store.class.getName(),
                "KeyGenerator.AES", AesGenerator.class.getName(),
                "KeyPairGenerator.RSA", RsaGenerator.class.getName())));
        Security.addProvider(new TestProvider(CIPHERS, Map.of(
                "Cipher.RSA/ECB/OAEPPadding", RsaCipher.class.getName())));
        // First, as on Android: the first provider that is asked decides which error the app gets.
        Security.insertProviderAt(new TestProvider(AES_CIPHERS, Map.of(
                "Cipher.AES/GCM/NoPadding", AesCipher.class.getName(),
                "Cipher.AES/GCM/NoPadding SupportedKeyClasses", AesKey.class.getName())), 1);
    }

    static void uninstall() {
        Security.removeProvider(STORE);
        Security.removeProvider(CIPHERS);
        Security.removeProvider(AES_CIPHERS);
        KEYS.clear();
        failAesKeyGeneration = false;
        failRsaKeyGeneration = false;
        deviceLocked = false;
        authenticatedWithPin = false;
        failGetKey = false;
        failDelete = false;
        rsaErrors = 0;
        duringAesUse = null;
    }

    /** Android 12 and newer delete the keys that need authentication. On Android 10 and 11 they stay, but can't be loaded. */
    static void removeScreenLock() {
        if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.R) {
            KEYS.values().forEach(key -> {
                if (key instanceof AesKey && ((AesKey) key).spec.isUserAuthenticationRequired()) {
                    ((AesKey) key).uninitialized = true;
                }
            });
        } else {
            KEYS.values().removeIf(key -> key instanceof AesKey && ((AesKey) key).spec.isUserAuthenticationRequired());
        }
    }

    /** What a new fingerprint does to keys that need authentication. */
    static void invalidateAesKeys() {
        for (Object key : KEYS.values()) {
            if (key instanceof AesKey) {
                ((AesKey) key).invalidated = true;
            }
        }
    }

    static final class AesKey implements SecretKey {
        private final SecretKey material;
        private final KeyGenParameterSpec spec;
        private boolean invalidated;
        private boolean uninitialized;

        AesKey(SecretKey material, KeyGenParameterSpec spec) {
            this.material = material;
            this.spec = spec;
        }

        @Override
        public String getAlgorithm() {
            return "AES";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }

    private static final class TestProvider extends Provider {
        @SuppressWarnings("deprecation")
        TestProvider(String name, Map<String, String> services) {
            super(name, 1.0, "");
            putAll(services);
        }
    }

    public static final class Store extends KeyStoreSpi {
        @Override
        public Key engineGetKey(String alias, char[] password) throws UnrecoverableKeyException {
            Object key = KEYS.get(alias);
            if (failGetKey && key instanceof AesKey) {
                throw (UnrecoverableKeyException) new UnrecoverableKeyException("Failed to obtain information about key").initCause(new Exception("busy"));
            }
            if (key instanceof AesKey && ((AesKey) key).uninitialized) {
                throw (UnrecoverableKeyException) new UnrecoverableKeyException("Failed to obtain information about key").initCause(new Exception("Keystore not initialized"));
            }
            if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.R && key instanceof AesKey && ((AesKey) key).invalidated) {
                throw new UnrecoverableKeyException("User changed or deleted their auth credentials");
            }
            return key instanceof KeyPair ? ((KeyPair) key).getPrivate() : (Key) key;
        }

        @Override
        public Certificate engineGetCertificate(String alias) {
            Object key = KEYS.get(alias);
            return key instanceof KeyPair ? new TestCertificate(((KeyPair) key).getPublic()) : null;
        }

        @Override
        public void engineDeleteEntry(String alias) throws KeyStoreException {
            if (failDelete) {
                throw new KeyStoreException("Failed to delete entry: " + alias);
            }
            boolean cantBeLoaded = false;
            try {
                engineGetKey(alias, null);
            } catch (UnrecoverableKeyException e) {
                cantBeLoaded = Build.VERSION.SDK_INT <= Build.VERSION_CODES.R;
            }
            KEYS.remove(alias);
            if (cantBeLoaded) {
                // Android 10 and 11 delete the key, but report the error of loading it.
                throw new KeyStoreException("Failed to delete entry: " + alias);
            }
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            return KEYS.containsKey(alias);
        }

        @Override
        public Enumeration<String> engineAliases() {
            return Collections.enumeration(KEYS.keySet());
        }

        @Override
        public int engineSize() {
            return KEYS.size();
        }

        @Override
        public boolean engineIsKeyEntry(String alias) {
            return KEYS.containsKey(alias);
        }

        @Override
        public boolean engineIsCertificateEntry(String alias) {
            return false;
        }

        @Override
        public Certificate[] engineGetCertificateChain(String alias) {
            return null;
        }

        @Override
        public Date engineGetCreationDate(String alias) {
            return null;
        }

        @Override
        public String engineGetCertificateAlias(Certificate cert) {
            return null;
        }

        @Override
        public void engineSetKeyEntry(String alias, Key key, char[] password, Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetKeyEntry(String alias, byte[] key, Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetCertificateEntry(String alias, Certificate cert) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineStore(OutputStream stream, char[] password) {
        }

        @Override
        public void engineLoad(InputStream stream, char[] password) {
        }
    }

    private static final class TestCertificate extends Certificate {
        private final PublicKey key;

        TestCertificate(PublicKey key) {
            super("X.509");
            this.key = key;
        }

        @Override
        public PublicKey getPublicKey() {
            return key;
        }

        @Override
        public byte[] getEncoded() {
            return new byte[0];
        }

        @Override
        public void verify(PublicKey key) {
        }

        @Override
        public void verify(PublicKey key, String provider) {
        }

        @Override
        public String toString() {
            return "TestCertificate";
        }
    }

    public static final class AesGenerator extends KeyGeneratorSpi {
        private KeyGenParameterSpec spec;

        @Override
        protected void engineInit(AlgorithmParameterSpec params, SecureRandom random) {
            spec = (KeyGenParameterSpec) params;
        }

        @Override
        protected void engineInit(SecureRandom random) {
        }

        @Override
        protected void engineInit(int size, SecureRandom random) {
        }

        @Override
        protected SecretKey engineGenerateKey() {
            if (failAesKeyGeneration) {
                throw new ProviderException("Keystore key generation failed");
            }
            try {
                KeyGenerator generator = KeyGenerator.getInstance("AES");
                generator.init(256);
                SecretKey key = new AesKey(generator.generateKey(), spec);
                KEYS.put(spec.getKeystoreAlias(), key);
                return key;
            } catch (NoSuchAlgorithmException e) {
                throw new ProviderException(e);
            }
        }
    }

    public static final class RsaGenerator extends KeyPairGeneratorSpi {
        private String alias;

        @Override
        public void initialize(AlgorithmParameterSpec params, SecureRandom random) {
            alias = ((KeyGenParameterSpec) params).getKeystoreAlias();
        }

        @Override
        public void initialize(int size, SecureRandom random) {
        }

        @Override
        public KeyPair generateKeyPair() {
            if (failRsaKeyGeneration) {
                throw new ProviderException("Keystore key generation failed");
            }
            try {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
                generator.initialize(2048);
                KeyPair pair = generator.generateKeyPair();
                KEYS.put(alias, pair);
                return pair;
            } catch (NoSuchAlgorithmException e) {
                throw new ProviderException(e);
            }
        }
    }

    /** Encrypts and decrypts with the JDK's own provider. */
    public static final class AesCipher extends DelegatingCipher {
        private AesKey key;

        public AesCipher() throws Exception {
            super(Cipher.getInstance("AES/GCM/NoPadding", "SunJCE"));
        }

        private SecretKey use(Key key) throws InvalidKeyException {
            this.key = (AesKey) key;
            if (this.key.invalidated) {
                throw new KeyPermanentlyInvalidatedException();
            }
            if (deviceLocked && this.key.spec.isUnlockedDeviceRequired()) {
                throw new InvalidKeyException("Keystore operation failed");
            }
            return this.key.material;
        }

        @Override
        protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException {
            cipher.init(mode, use(key));
        }

        @Override
        protected void engineInit(int mode, Key key, AlgorithmParameterSpec params, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            cipher.init(mode, use(key), params);
        }

        @Override
        protected byte[] engineDoFinal(byte[] input, int offset, int length) throws IllegalBlockSizeException, BadPaddingException {
            boolean pinAllowed = (key.spec.getUserAuthenticationType() & KeyProperties.AUTH_DEVICE_CREDENTIAL) != 0;
            if (authenticatedWithPin && key.spec.isUserAuthenticationRequired() && !pinAllowed) {
                throw new IllegalBlockSizeException(); // Android gives no message here either.
            }
            if (duringAesUse != null) {
                Runnable other = duringAesUse;
                duringAesUse = null;
                other.run();
            }
            return cipher.doFinal(input, offset, length);
        }

        @Override
        protected byte[] engineGetIV() {
            return cipher.getIV();
        }
    }

    /** Wraps and unwraps with the default provider. */
    public static final class RsaCipher extends DelegatingCipher {
        public RsaCipher() throws Exception {
            super(Cipher.getInstance("RSA/ECB/OAEPPadding"));
        }

        @Override
        protected void engineInit(int mode, Key key, AlgorithmParameterSpec params, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            if (rsaErrors > 0) {
                rsaErrors--;
                throw new InvalidKeyException("Keystore operation failed");
            }
            cipher.init(mode, key, params);
        }

        @Override
        protected byte[] engineWrap(Key key) throws IllegalBlockSizeException, InvalidKeyException {
            return cipher.wrap(key);
        }

        @Override
        protected Key engineUnwrap(byte[] wrapped, String algorithm, int type)
                throws InvalidKeyException, NoSuchAlgorithmException {
            return cipher.unwrap(wrapped, algorithm, type);
        }
    }

    private abstract static class DelegatingCipher extends CipherSpi {
        final Cipher cipher;

        DelegatingCipher(Cipher cipher) {
            this.cipher = cipher;
        }

        @Override
        protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException {
            throw new UnsupportedOperationException();
        }

        @Override
        protected void engineInit(int mode, Key key, AlgorithmParameters params, SecureRandom random) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected byte[] engineUpdate(byte[] input, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected int engineUpdate(byte[] input, int offset, int length, byte[] output, int outputOffset) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected byte[] engineDoFinal(byte[] input, int offset, int length) throws IllegalBlockSizeException, BadPaddingException {
            throw new UnsupportedOperationException();
        }

        @Override
        protected int engineDoFinal(byte[] input, int offset, int length, byte[] output, int outputOffset) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected void engineSetMode(String mode) {
        }

        @Override
        protected void engineSetPadding(String padding) {
        }

        @Override
        protected int engineGetBlockSize() {
            return 0;
        }

        @Override
        protected int engineGetOutputSize(int length) {
            return cipher.getOutputSize(length);
        }

        @Override
        protected byte[] engineGetIV() {
            return null;
        }

        @Override
        protected AlgorithmParameters engineGetParameters() {
            return null;
        }
    }
}
