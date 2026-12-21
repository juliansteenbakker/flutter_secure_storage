package com.it_nomads.fluttersecurestorage;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import com.it_nomads.fluttersecurestorage.ciphers.KeyCipher;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipher;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipherFactory;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Regression tests for backup-protected migration decryption failure handling (#1321).
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class FlutterSecureStorageMigrationWithBackupTest {

    private static final String PREF_KEY_ALGORITHM = "FlutterSecureSAlgorithmKey";
    private static final String PREF_STORAGE_ALGORITHM = "FlutterSecureSAlgorithmStorage";
    private static final String SAVED_KEY_ALG = "RSA_ECB_PKCS1Padding";
    private static final String SAVED_STORAGE_ALG = "AES_CBC_PKCS7Padding";
    private static final String KEY_PREFIX = "TestPrefix";

    private Context context;
    private SharedPreferences dataSource;
    private SharedPreferences keyStorage;
    private NamespacedConfigSource configSource;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        dataSource = context.getSharedPreferences("FlutterSecureStorage", Context.MODE_PRIVATE);
        keyStorage = context.getSharedPreferences("FlutterSecureKeyStorage", Context.MODE_PRIVATE);
        configSource = new NamespacedConfigSource(context, "FlutterSecureStorage");

        dataSource.edit().clear().commit();
        keyStorage.edit().clear().commit();
        configSource.edit().clear().commit();
        context.getSharedPreferences("FlutterSecureStorageConfiguration", Context.MODE_PRIVATE)
                .edit().clear().commit();
    }

    private FlutterSecureStorageConfig buildConfig(boolean resetOnError) {
        Map<String, Object> options = new HashMap<>();
        options.put(FlutterSecureStorageConfig.PREF_OPTION_PREFIX, KEY_PREFIX);
        options.put(FlutterSecureStorageConfig.PREF_OPTION_MIGRATE_ON_ALGORITHM_CHANGE, "true");
        options.put(FlutterSecureStorageConfig.PREF_OPTION_MIGRATE_WITH_BACKUP, "true");
        options.put(FlutterSecureStorageConfig.PREF_OPTION_DELETE_ON_FAILURE, String.valueOf(resetOnError));
        return new FlutterSecureStorageConfig(options);
    }

    private FlutterSecureStorage createStorage(FlutterSecureStorageConfig config,
                                               StorageCipherFactory factory) throws Exception {
        FlutterSecureStorage storage = new FlutterSecureStorage(context);
        Field configField = FlutterSecureStorage.class.getDeclaredField("config");
        configField.setAccessible(true);
        configField.set(storage, config);

        Field factoryField = FlutterSecureStorage.class.getDeclaredField("storageCipherFactory");
        factoryField.setAccessible(true);
        factoryField.set(storage, factory);
        return storage;
    }

    private void invokeMigrateNonBiometricWithBackup(FlutterSecureStorage storage,
                                                     SecurePreferencesCallback<Void> callback) throws Exception {
        Method method = FlutterSecureStorage.class.getDeclaredMethod(
                "migrateNonBiometricWithBackup",
                NamespacedConfigSource.class,
                SharedPreferences.class,
                SecurePreferencesCallback.class);
        method.setAccessible(true);
        method.invoke(storage, configSource, dataSource, callback);
    }

    private void invokeHandleKeyMismatch(FlutterSecureStorage storage,
                                         SecurePreferencesCallback<Void> callback) throws Exception {
        Method method = FlutterSecureStorage.class.getDeclaredMethod(
                "handleKeyMismatch",
                NamespacedConfigSource.class,
                SecurePreferencesCallback.class,
                Exception.class,
                String.class);
        method.setAccessible(true);
        method.invoke(storage, configSource, callback, null, "Algorithm changed detected");
    }

    private static String encode(byte[] bytes) {
        return Base64.encodeToString(bytes, Base64.NO_WRAP);
    }

    // -------------------------------------------------------------------------
    // Regression tests for #1321
    // -------------------------------------------------------------------------

    @Test
    public void migrateNonBiometricWithBackup_decryptFailure_failsAndPreservesOriginalsAndBackup() throws Exception {
        FlutterSecureStorageConfig config = buildConfig(false);
        configSource.edit()
                .putString(PREF_KEY_ALGORITHM, SAVED_KEY_ALG)
                .putString(PREF_STORAGE_ALGORITHM, SAVED_STORAGE_ALG)
                .commit();

        byte[] validCiphertext = "OLD:alpha".getBytes(StandardCharsets.UTF_8);
        byte[] corruptedCiphertext = "CORRUPT".getBytes(StandardCharsets.UTF_8);
        String encodedA = encode(validCiphertext);
        String encodedB = encode(corruptedCiphertext);

        dataSource.edit()
                .putString(KEY_PREFIX + "_a", encodedA)
                .putString(KEY_PREFIX + "_b", encodedB)
                .commit();
        keyStorage.edit()
                .putString("wrappedKey", "oldWrappedKey")
                .commit();

        FakeStorageCipher savedCipher = new FakeStorageCipher("OLD:", corruptedCiphertext);
        FakeStorageCipher currentCipher = new FakeStorageCipher("NEW:", null);
        AtomicBoolean currentCipherRequested = new AtomicBoolean(false);
        FakeStorageCipherFactory factory = new FakeStorageCipherFactory(
                configSource, config, savedCipher, currentCipher, currentCipherRequested);

        FlutterSecureStorage storage = createStorage(config, factory);

        AtomicBoolean succeeded = new AtomicBoolean(false);
        AtomicReference<Exception> errorRef = new AtomicReference<>();

        invokeMigrateNonBiometricWithBackup(storage, new SecurePreferencesCallback<>() {
            @Override
            public void onSuccess(Void result) {
                succeeded.set(true);
            }

            @Override
            public void onError(Exception e) {
                errorRef.set(e);
            }
        });

        // Must fail instead of silently dropping the undecryptable key and reporting success
        assertFalse("Migration must not report success when a _BACKUP key fails to decrypt", succeeded.get());
        assertNotNull("Migration must report an error when a _BACKUP key fails to decrypt", errorRef.get());
        assertFalse("Current cipher must not be initialized after decrypt failure", currentCipherRequested.get());

        // Originals must be preserved (step 4 deleteOriginalData must not have run)
        assertEquals(encodedA, dataSource.getString(KEY_PREFIX + "_a", null));
        assertEquals(encodedB, dataSource.getString(KEY_PREFIX + "_b", null));

        // _BACKUP copies must be preserved (step 7 deleteBackup must not have run)
        assertEquals(encodedA, dataSource.getString(KEY_PREFIX + "_a_BACKUP", null));
        assertEquals(encodedB, dataSource.getString(KEY_PREFIX + "_b_BACKUP", null));

        // Wrapped keys and backup status must be preserved for retry
        assertEquals("oldWrappedKey", keyStorage.getString("wrappedKey", null));
        assertEquals("oldWrappedKey", keyStorage.getString("wrappedKey_BACKUP", null));
        assertEquals(MigrationBackup.STATUS_COMPLETE, MigrationBackup.getBackupStatus(configSource, config));

        // Algorithm markers must remain unchanged so migration retries on next start
        assertEquals(SAVED_KEY_ALG, configSource.getString(PREF_KEY_ALGORITHM, null));
        assertEquals(SAVED_STORAGE_ALG, configSource.getString(PREF_STORAGE_ALGORITHM, null));
    }

    @Test
    public void handleKeyMismatch_resetOnErrorFalse_decryptFailure_propagatesErrorAndPreservesData() throws Exception {
        FlutterSecureStorageConfig config = buildConfig(false);
        configSource.edit()
                .putString(PREF_KEY_ALGORITHM, SAVED_KEY_ALG)
                .putString(PREF_STORAGE_ALGORITHM, SAVED_STORAGE_ALG)
                .commit();

        byte[] validCiphertext = "OLD:alpha".getBytes(StandardCharsets.UTF_8);
        byte[] corruptedCiphertext = "CORRUPT".getBytes(StandardCharsets.UTF_8);
        String encodedA = encode(validCiphertext);
        String encodedB = encode(corruptedCiphertext);

        dataSource.edit()
                .putString(KEY_PREFIX + "_a", encodedA)
                .putString(KEY_PREFIX + "_b", encodedB)
                .commit();
        keyStorage.edit()
                .putString("wrappedKey", "oldWrappedKey")
                .commit();

        FakeStorageCipher savedCipher = new FakeStorageCipher("OLD:", corruptedCiphertext);
        FakeStorageCipher currentCipher = new FakeStorageCipher("NEW:", null);
        FakeStorageCipherFactory factory = new FakeStorageCipherFactory(
                configSource, config, savedCipher, currentCipher, new AtomicBoolean(false));

        FlutterSecureStorage storage = createStorage(config, factory);

        AtomicBoolean succeeded = new AtomicBoolean(false);
        AtomicReference<Exception> errorRef = new AtomicReference<>();

        invokeHandleKeyMismatch(storage, new SecurePreferencesCallback<>() {
            @Override
            public void onSuccess(Void result) {
                succeeded.set(true);
            }

            @Override
            public void onError(Exception e) {
                errorRef.set(e);
            }
        });

        assertFalse(succeeded.get());
        assertNotNull(errorRef.get());

        // Originals and _BACKUP copies both remain intact
        assertEquals(encodedA, dataSource.getString(KEY_PREFIX + "_a", null));
        assertEquals(encodedB, dataSource.getString(KEY_PREFIX + "_b", null));
        assertEquals(encodedA, dataSource.getString(KEY_PREFIX + "_a_BACKUP", null));
        assertEquals(encodedB, dataSource.getString(KEY_PREFIX + "_b_BACKUP", null));
        assertEquals(SAVED_KEY_ALG, configSource.getString(PREF_KEY_ALGORITHM, null));
    }

    @Test
    public void handleKeyMismatch_resetOnErrorTrue_decryptFailure_deletesDataAndKeys() throws Exception {
        FlutterSecureStorageConfig config = buildConfig(true);
        configSource.edit()
                .putString(PREF_KEY_ALGORITHM, SAVED_KEY_ALG)
                .putString(PREF_STORAGE_ALGORITHM, SAVED_STORAGE_ALG)
                .commit();

        byte[] validCiphertext = "OLD:alpha".getBytes(StandardCharsets.UTF_8);
        byte[] corruptedCiphertext = "CORRUPT".getBytes(StandardCharsets.UTF_8);

        dataSource.edit()
                .putString(KEY_PREFIX + "_a", encode(validCiphertext))
                .putString(KEY_PREFIX + "_b", encode(corruptedCiphertext))
                .commit();
        keyStorage.edit()
                .putString("wrappedKey", "oldWrappedKey")
                .commit();

        FakeStorageCipher savedCipher = new FakeStorageCipher("OLD:", corruptedCiphertext);
        FakeStorageCipher currentCipher = new FakeStorageCipher("NEW:", null);
        FakeStorageCipherFactory factory = new FakeStorageCipherFactory(
                configSource, config, savedCipher, currentCipher, new AtomicBoolean(false));

        FlutterSecureStorage storage = createStorage(config, factory);

        invokeHandleKeyMismatch(storage, new SecurePreferencesCallback<>() {
            @Override
            public void onSuccess(Void result) {
                // Re-initialization after deleteAllDataAndKeys may fail in Robolectric
                // without AndroidKeyStore; we verify the resetOnError cleanup happened below.
            }

            @Override
            public void onError(Exception e) {
                // Expected in Robolectric when initializeStorageCipher touches AndroidKeyStore.
            }
        });

        // resetOnError=true must trigger deleteAllDataAndKeys, clearing originals, _BACKUP, and keys
        assertNull(dataSource.getString(KEY_PREFIX + "_a", null));
        assertNull(dataSource.getString(KEY_PREFIX + "_b", null));
        assertNull(dataSource.getString(KEY_PREFIX + "_a_BACKUP", null));
        assertNull(dataSource.getString(KEY_PREFIX + "_b_BACKUP", null));
        assertTrue(keyStorage.getAll().isEmpty());
        assertEquals("RSA_ECB_OAEPwithSHA_256andMGF1Padding", configSource.getString(PREF_KEY_ALGORITHM, null));
        assertEquals("AES_GCM_NoPadding", configSource.getString(PREF_STORAGE_ALGORITHM, null));
    }

    @Test
    public void migrateNonBiometricWithBackup_allEntriesValid_succeedsAndCleansUpBackup() throws Exception {
        FlutterSecureStorageConfig config = buildConfig(false);
        configSource.edit()
                .putString(PREF_KEY_ALGORITHM, SAVED_KEY_ALG)
                .putString(PREF_STORAGE_ALGORITHM, SAVED_STORAGE_ALG)
                .commit();

        String encodedA = encode("OLD:alpha".getBytes(StandardCharsets.UTF_8));
        String encodedB = encode("OLD:beta".getBytes(StandardCharsets.UTF_8));

        dataSource.edit()
                .putString(KEY_PREFIX + "_a", encodedA)
                .putString(KEY_PREFIX + "_b", encodedB)
                .commit();
        keyStorage.edit()
                .putString("wrappedKey", "oldWrappedKey")
                .commit();

        FakeStorageCipher savedCipher = new FakeStorageCipher("OLD:", null);
        FakeStorageCipher currentCipher = new FakeStorageCipher("NEW:", null);
        FakeStorageCipherFactory factory = new FakeStorageCipherFactory(
                configSource, config, savedCipher, currentCipher, new AtomicBoolean(false));

        FlutterSecureStorage storage = createStorage(config, factory);

        AtomicBoolean succeeded = new AtomicBoolean(false);
        AtomicReference<Exception> errorRef = new AtomicReference<>();

        invokeMigrateNonBiometricWithBackup(storage, new SecurePreferencesCallback<>() {
            @Override
            public void onSuccess(Void result) {
                succeeded.set(true);
            }

            @Override
            public void onError(Exception e) {
                errorRef.set(e);
            }
        });

        assertTrue("Expected migration to succeed", succeeded.get());
        assertNull(errorRef.get());

        // Entries re-encrypted with current cipher
        String newA = new String(
                currentCipher.decrypt(Base64.decode(dataSource.getString(KEY_PREFIX + "_a", null), 0)),
                StandardCharsets.UTF_8);
        String newB = new String(
                currentCipher.decrypt(Base64.decode(dataSource.getString(KEY_PREFIX + "_b", null), 0)),
                StandardCharsets.UTF_8);
        assertEquals("alpha", newA);
        assertEquals("beta", newB);

        // Backup entries and status cleaned up
        assertNull(dataSource.getString(KEY_PREFIX + "_a_BACKUP", null));
        assertNull(dataSource.getString(KEY_PREFIX + "_b_BACKUP", null));
        assertNull(MigrationBackup.getBackupStatus(configSource, config));
        assertEquals("RSA_ECB_OAEPwithSHA_256andMGF1Padding", configSource.getString(PREF_KEY_ALGORITHM, null));
        assertEquals("AES_GCM_NoPadding", configSource.getString(PREF_STORAGE_ALGORITHM, null));
    }

    // -------------------------------------------------------------------------
    // Test doubles
    // -------------------------------------------------------------------------

    private static class FakeStorageCipher implements StorageCipher {
        private final String prefix;
        private final byte[] failOnInput;

        FakeStorageCipher(String prefix, byte[] failOnInput) {
            this.prefix = prefix;
            this.failOnInput = failOnInput;
        }

        @Override
        public byte[] encrypt(byte[] input) {
            String plain = new String(input, StandardCharsets.UTF_8);
            return (prefix + plain).getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public byte[] decrypt(byte[] input) throws Exception {
            if (failOnInput != null && Arrays.equals(failOnInput, input)) {
                throw new IllegalBlockSizeException("Simulated corrupted ciphertext");
            }
            String text = new String(input, StandardCharsets.UTF_8);
            if (!text.startsWith(prefix)) {
                throw new IllegalBlockSizeException("Unexpected cipher prefix");
            }
            return text.substring(prefix.length()).getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public void deleteKey(Context context) {
            // no-op
        }
    }

    private static class NoOpKeyCipher implements KeyCipher {
        @Override
        public byte[] wrap(Key key) {
            return new byte[0];
        }

        @Override
        public Key unwrap(byte[] wrappedKey, String algorithm) {
            return null;
        }

        @Override
        public void deleteKey() {
            // no-op
        }

        @Override
        public Cipher getCipher(Context context) {
            return null;
        }
    }

    private static class FakeStorageCipherFactory extends StorageCipherFactory {
        private final StorageCipher savedCipher;
        private final StorageCipher currentCipher;
        private final AtomicBoolean currentCipherRequested;

        FakeStorageCipherFactory(NamespacedConfigSource configSource,
                                 FlutterSecureStorageConfig config,
                                 StorageCipher savedCipher,
                                 StorageCipher currentCipher,
                                 AtomicBoolean currentCipherRequested) {
            super(configSource,
                    config.getPrefOptionKeyCipherAlgorithm(),
                    config.getPrefOptionStorageCipherAlgorithm(),
                    config);
            this.savedCipher = savedCipher;
            this.currentCipher = currentCipher;
            this.currentCipherRequested = currentCipherRequested;
        }

        @Override
        public boolean changedKeyAlgorithm() {
            return true;
        }

        @Override
        public StorageCipher getSavedStorageCipher(Context context, Cipher cipher) {
            return savedCipher;
        }

        @Override
        public StorageCipher getCurrentStorageCipher(Context context, Cipher cipher) {
            currentCipherRequested.set(true);
            return currentCipher;
        }

        @Override
        public KeyCipher getSavedKeyCipher(Context context) {
            return new NoOpKeyCipher();
        }

        @Override
        public KeyCipher getCurrentKeyCipher(Context context) {
            return new NoOpKeyCipher();
        }
    }
}
