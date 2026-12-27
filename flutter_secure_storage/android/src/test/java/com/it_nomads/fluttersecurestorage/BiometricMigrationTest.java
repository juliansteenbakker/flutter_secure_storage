package com.it_nomads.fluttersecurestorage;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.util.ReflectionHelpers;
import org.robolectric.util.ReflectionHelpers.ClassParameter;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Executor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Switching an existing store to or from biometrics must not lose its values when the switch
 * can't be completed. Every {@link Start} stands for a new start of the app, or for a second
 * Flutter engine in the same process.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34, shadows = BiometricMigrationTest.ShadowPrompt.class)
public class BiometricMigrationTest {

    private static final String KEY_MARKER = "FlutterSecureSAlgorithmKey";
    private static final String STORAGE_MARKER = "FlutterSecureSAlgorithmStorage";
    private static final String RSA = "RSA_ECB_OAEPwithSHA_256andMGF1Padding";
    private static final String AES = "AES_GCM_NoPadding";
    private static final String AES_WRAPPED_KEY = "BVGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";
    private static final String RSA_WRAPPED_KEY = "AESVGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";

    /** Android shows one prompt at a time: a new one cancels the one that is still open. */
    @Implements(BiometricPrompt.class)
    public static class ShadowPrompt {
        private static BiometricPrompt.CryptoObject crypto;
        private static BiometricPrompt.AuthenticationCallback open;

        @Implementation
        protected void authenticate(BiometricPrompt.CryptoObject newCrypto, CancellationSignal cancel,
                                    Executor executor, BiometricPrompt.AuthenticationCallback callback) {
            BiometricPrompt.AuthenticationCallback previous = open;
            crypto = newCrypto;
            open = callback;
            if (previous != null) {
                previous.onAuthenticationError(BiometricPrompt.BIOMETRIC_ERROR_CANCELED, "Authentication canceled");
            }
        }

        static void accept() {
            accepted().run();
        }

        /** The user has authenticated. The app is told when the result runs. */
        static Runnable accepted() {
            BiometricPrompt.CryptoObject accepted = crypto;
            BiometricPrompt.AuthenticationCallback callback = take();
            return () -> callback.onAuthenticationSucceeded(ReflectionHelpers.callConstructor(BiometricPrompt.AuthenticationResult.class,
                    ClassParameter.from(BiometricPrompt.CryptoObject.class, accepted), ClassParameter.from(int.class, 1)));
        }

        static void dismiss() {
            take().onAuthenticationError(BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED, "Authentication canceled");
        }

        private static BiometricPrompt.AuthenticationCallback take() {
            assertNotNull("no prompt is open", open);
            BiometricPrompt.AuthenticationCallback callback = open;
            open = null;
            return callback;
        }
    }

    private static class Outcome<T> implements SecurePreferencesCallback<T> {
        boolean succeeded;
        T value;
        Exception error;

        @Override
        public void onSuccess(T result) {
            succeeded = true;
            value = result;
        }

        @Override
        public void onError(Exception e) {
            error = e;
        }
    }

    private static class Start {
        final FlutterSecureStorage storage;
        Outcome<Void> ready;

        Start(FlutterSecureStorageConfig config) {
            this(config, RuntimeEnvironment.getApplication());
        }

        Start(FlutterSecureStorageConfig config, Context context) {
            storage = new FlutterSecureStorage(context);
            call(config);
        }

        void call(FlutterSecureStorageConfig config) {
            ready = new Outcome<>();
            storage.initialize(config, ready);
        }

        Map<String, String> readAll() {
            assertNull(ready.error);
            assertTrue("not initialized", ready.succeeded);
            Outcome<Map<String, String>> all = new Outcome<>();
            storage.readAll(all);
            assertNull(all.error);
            return all.value;
        }
    }

    private static final Map<String, String> VALUES = Map.of("token", "secret", "pin", "1234");

    @Before
    public void setUp() {
        FakeAndroidKeyStore.install();
        ShadowPrompt.open = null;
        setScreenLock(true);
        sdk = Build.VERSION.SDK_INT;

        writeValues(plain());
    }

    private int sdk;

    private static void setAndroidVersion(int sdk) {
        ReflectionHelpers.setStaticField(Build.VERSION.class, "SDK_INT", sdk);
    }

    private static void writeValues(FlutterSecureStorageConfig config) {
        Start start = new Start(config);
        for (Map.Entry<String, String> value : VALUES.entrySet()) {
            Outcome<Void> written = new Outcome<>();
            start.storage.write(start.storage.addPrefixToKey(value.getKey()), value.getValue(), written);
            assertTrue(written.succeeded);
        }
    }

    @After
    public void tearDown() {
        setAndroidVersion(sdk);
        FakeAndroidKeyStore.uninstall();
    }

    private static void setScreenLock(boolean set) {
        Shadows.shadowOf(RuntimeEnvironment.getApplication().getSystemService(KeyguardManager.class)).setIsDeviceSecure(set);
    }

    /** The options as Dart sends them, where resetOnError is true by default. */
    private static FlutterSecureStorageConfig config(String... options) {
        Map<String, Object> map = new HashMap<>();
        map.put(FlutterSecureStorageConfig.PREF_OPTION_DELETE_ON_FAILURE, "true");
        for (int i = 0; i < options.length; i += 2) {
            map.put(options[i], options[i + 1]);
        }
        return new FlutterSecureStorageConfig(map);
    }

    private static FlutterSecureStorageConfig plain() {
        return config();
    }

    private static FlutterSecureStorageConfig biometric() {
        return biometric(FlutterSecureStorageConfig.PREF_OPTION_DELETE_ON_FAILURE, "true");
    }

    private static FlutterSecureStorageConfig biometric(String option, String value) {
        return config(FlutterSecureStorageConfig.PREF_OPTION_KEY_CIPHER_ALGORITHM, AES, option, value);
    }

    private static SharedPreferences markers() {
        return preferences("FlutterSecureStorageConfiguration:FlutterSecureStorage");
    }

    private static SharedPreferences keys() {
        return preferences("FlutterSecureKeyStorage");
    }

    private static SharedPreferences preferences(String name) {
        return RuntimeEnvironment.getApplication().getSharedPreferences(name, Context.MODE_PRIVATE);
    }

    private static final FlutterSecureStorageConfig BACKUP = config(FlutterSecureStorageConfig.PREF_OPTION_MIGRATE_WITH_BACKUP, "true");
    private static final FlutterSecureStorageConfig BIOMETRIC_BACKUP = biometric(FlutterSecureStorageConfig.PREF_OPTION_MIGRATE_WITH_BACKUP, "true");
    private static final FlutterSecureStorageConfig FINGERPRINT_ONLY = biometric(FlutterSecureStorageConfig.PREF_OPTION_BIOMETRIC_TYPE, "strongBiometricOnly");

    /** commit() can't write this file. As on Android, the change stays in memory. */
    private static Context fullDiskFor(String file) {
        return new ContextWrapper(RuntimeEnvironment.getApplication()) {
            @Override
            public Context getApplicationContext() {
                return this;
            }

            @Override
            public SharedPreferences getSharedPreferences(String name, int mode) {
                SharedPreferences real = super.getSharedPreferences(name, mode);
                return name.equals(file) ? proxy(SharedPreferences.class, real, false) : real;
            }
        };
    }

    private static <T> T proxy(Class<T> type, T real, boolean diskWorks) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, method, args) -> {
            if (method.getName().equals("commit")) {
                ((SharedPreferences.Editor) real).apply();
                return diskWorks;
            }
            Object result = method.invoke(real, args);
            if (method.getName().equals("edit")) {
                return proxy(SharedPreferences.Editor.class, (SharedPreferences.Editor) result, diskWorks);
            }
            return result == real ? proxy : result;
        }));
    }

    private static void assertSwitches(FlutterSecureStorageConfig config) {
        Start start = new Start(config);
        ShadowPrompt.accept();
        assertEquals(VALUES, start.readAll());
    }

    private static void assertDismissedAndKept(Start start) {
        assertTrue(start.ready.error.getMessage(), start.ready.error.getMessage().contains("Authentication canceled"));
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    private static void switchToBiometrics() {
        assertSwitches(biometric());
    }

    @Test
    public void toBiometric_accepted() {
        switchToBiometrics();

        assertEquals(AES, markers().getString(KEY_MARKER, null));
        assertSwitches(biometric());
    }

    @Test
    public void toBiometric_dismissed_keepsValues() {
        Start start = new Start(biometric());
        ShadowPrompt.dismiss();

        assertDismissedAndKept(start);
        switchToBiometrics();
    }

    @Test
    public void toBiometric_dismissed_nextCallTriesAgain() {
        Start start = new Start(biometric());
        ShadowPrompt.dismiss();

        start.call(biometric());
        ShadowPrompt.accept();
        assertEquals(VALUES, start.readAll());
    }

    @Test
    public void toBiometric_twoCallsAtOnce_keepsValues() {
        Start start = new Start(biometric());
        Outcome<Void> second = new Outcome<>();
        start.storage.initialize(biometric(), second);
        ShadowPrompt.accept();

        assertNotNull(start.ready.error);
        assertTrue(second.succeeded);
        Start next = new Start(biometric());
        ShadowPrompt.accept();
        assertEquals(VALUES, next.readAll());
    }

    @Test
    public void toBiometric_noKeyWithoutScreenLock_keepsValues() {
        setScreenLock(false);
        FakeAndroidKeyStore.failAesKeyGeneration = true;

        Start start = new Start(biometric());

        assertTrue(start.ready.error.getMessage().contains("Keystore key generation failed"));
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void toBiometric_enforcedWithoutScreenLock_keepsValues() {
        setScreenLock(false);

        Start start = new Start(biometric(FlutterSecureStorageConfig.PREF_OPTION_ENFORCE_BIOMETRICS, "true"));

        assertTrue(start.ready.error.getMessage().startsWith("BIOMETRIC_UNAVAILABLE"));
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void toBiometric_appClosedDuringPrompt_keepsValues() {
        new Start(biometric());
        ShadowPrompt.open = null;

        switchToBiometrics();
    }

    @Test
    public void toBiometric_withBackup_dismissed_keepsValues() {
        FlutterSecureStorageConfig backup = biometric(FlutterSecureStorageConfig.PREF_OPTION_MIGRATE_WITH_BACKUP, "true");
        Start start = new Start(backup);
        ShadowPrompt.dismiss();

        assertDismissedAndKept(start);

        Start next = new Start(backup);
        ShadowPrompt.accept();
        assertEquals(VALUES, next.readAll());
    }

    @Test
    public void toBiometric_withoutReset_dismissed_canBeReadLater() {
        FlutterSecureStorageConfig noReset = biometric(FlutterSecureStorageConfig.PREF_OPTION_DELETE_ON_FAILURE, "false");
        Start start = new Start(noReset);
        ShadowPrompt.dismiss();

        assertDismissedAndKept(start);

        Start next = new Start(noReset);
        ShadowPrompt.accept();
        assertEquals(VALUES, next.readAll());
    }

    @Test
    public void toBiometric_withoutMarkers_dismissed_keepsValues() {
        markers().edit().remove(KEY_MARKER).remove(STORAGE_MARKER).commit();

        Start start = new Start(biometric());
        ShadowPrompt.dismiss();

        assertNotNull(start.ready.error);
        switchToBiometrics();
    }

    @Test
    public void toBiometric_appClosedBeforeMarkersWereWritten_keepsValues() {
        switchToBiometrics();
        markers().edit().putString(KEY_MARKER, RSA).commit();

        switchToBiometrics();
    }

    @Test
    public void toBiometric_unusableLeftoverKey_isReplaced() {
        switchToBiometrics();
        Start back = new Start(plain());
        ShadowPrompt.accept();
        assertEquals(VALUES, back.readAll());
        keys().edit().putString("KeyStoreIV1", "AAAAAAAAAAAAAAAA").commit();

        Start start = new Start(biometric());
        ShadowPrompt.accept();

        assertNotNull(start.ready.error);
        assertEquals(VALUES, new Start(plain()).readAll());
        switchToBiometrics();
    }

    @Test
    public void toBiometric_oneUnreadableValue_stillResetsTheStore() {
        String key = new Start(plain()).storage.addPrefixToKey("token");
        preferences("FlutterSecureStorage").edit().putString(key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").commit();
        Start start = new Start(biometric());
        ShadowPrompt.accept();
        ShadowPrompt.accept();

        assertEquals(Map.of(), start.readAll());
    }

    @Test
    public void fromBiometric_accepted() {
        switchToBiometrics();

        Start start = new Start(plain());
        ShadowPrompt.accept();

        assertEquals(VALUES, start.readAll());
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void fromBiometric_dismissed_keepsValues() {
        switchToBiometrics();

        Start start = new Start(plain());
        ShadowPrompt.dismiss();
        assertNotNull(start.ready.error);

        Start next = new Start(plain());
        ShadowPrompt.accept();
        assertEquals(VALUES, next.readAll());
    }

    @Test
    public void fromBiometric_withBackup_dismissed_keepsValues() {
        switchToBiometrics();
        FlutterSecureStorageConfig backup = config(FlutterSecureStorageConfig.PREF_OPTION_MIGRATE_WITH_BACKUP, "true");

        Start start = new Start(backup);
        ShadowPrompt.dismiss();
        assertNotNull(start.ready.error);

        Start next = new Start(backup);
        ShadowPrompt.accept();
        assertEquals(VALUES, next.readAll());
    }

    @Test
    public void fromBiometric_appClosedBeforeMarkersWereWritten_keepsValues() {
        switchToBiometrics();
        Start back = new Start(plain());
        ShadowPrompt.accept();
        assertEquals(VALUES, back.readAll());
        markers().edit().putString(KEY_MARKER, AES).commit();

        Start next = new Start(plain());
        ShadowPrompt.accept();
        assertEquals(VALUES, next.readAll());
    }

    @Test
    public void toBiometric_withoutScreenLock_needsNoPrompt() {
        setScreenLock(false);

        assertEquals(VALUES, new Start(biometric()).readAll());
        assertEquals(VALUES, new Start(biometric()).readAll());
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void toBiometric_otherTypeAfterDismissal_getsItsOwnKey() {
        new Start(FINGERPRINT_ONLY);
        ShadowPrompt.dismiss();

        FakeAndroidKeyStore.authenticatedWithPin = true;
        assertSwitches(biometric());
        assertSwitches(biometric());
    }

    @Test
    public void toBiometric_invalidatedLeftoverKey_isReplaced() {
        switchToBiometrics();
        assertSwitches(plain());
        FakeAndroidKeyStore.invalidateAesKeys();

        switchToBiometrics();
        assertSwitches(biometric());
    }

    @Test
    public void toBiometric_secondCallWhileTheFirstIsAccepted_keepsValues() {
        Start first = new Start(biometric());
        Runnable accepted = ShadowPrompt.accepted();
        Start second = new Start(biometric());
        accepted.run();

        assertNotNull(first.ready.error);
        ShadowPrompt.accept();
        assertEquals(VALUES, second.readAll());
        assertSwitches(biometric());
    }

    @Test
    public void toBiometric_valuesCantBeSaved_nextCallTriesAgain() {
        Start start = new Start(biometric(), fullDiskFor("FlutterSecureStorage"));
        ShadowPrompt.accept();

        assertTrue(start.ready.error.getMessage().contains("Failed to commit encrypted data"));
        assertEquals(VALUES, new Start(plain()).readAll());
        switchToBiometrics();
    }

    @Test
    public void toBiometric_newKeyCantBeSaved_nextCallTriesAgain() {
        Start start = new Start(biometric(), fullDiskFor("FlutterSecureKeyStorage"));
        ShadowPrompt.accept();

        assertTrue(start.ready.error.getMessage().contains("Failed to save the application key"));
        assertFalse(keys().contains(AES_WRAPPED_KEY));
        assertEquals(VALUES, new Start(plain()).readAll());
        switchToBiometrics();
        assertSwitches(biometric());
    }

    @Test
    public void fromBiometric_newKeyCantBeSaved_nextCallTriesAgain() {
        switchToBiometrics();
        removeRsaKey();
        keys().edit().remove(RSA_WRAPPED_KEY).commit();
        Start start = new Start(plain(), fullDiskFor("FlutterSecureKeyStorage"));
        ShadowPrompt.accept();

        assertTrue(start.ready.error.getMessage().contains("Failed to save the application key"));
        assertFalse(keys().contains(RSA_WRAPPED_KEY));
        assertSwitches(plain());
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void fromBiometric_pinForAFingerprintOnlyKey_keepsValues() {
        assertSwitches(FINGERPRINT_ONLY);

        FakeAndroidKeyStore.authenticatedWithPin = true;
        Start start = new Start(plain());
        ShadowPrompt.accept();
        assertTrue(start.ready.error.getMessage().startsWith("IllegalBlockSizeException (No data was deleted."));

        FakeAndroidKeyStore.authenticatedWithPin = false;
        assertSwitches(plain());
    }

    @Test
    public void fromBiometric_lockedDevice_keepsValues() {
        switchToBiometrics();

        FakeAndroidKeyStore.deviceLocked = true;
        assertNotNull(new Start(plain()).ready.error);

        FakeAndroidKeyStore.deviceLocked = false;
        assertSwitches(plain());
    }

    @Test
    public void fromBiometric_newKeyCantBeCreated_keepsValues() {
        switchToBiometrics();
        removeRsaKey();
        keys().edit().remove(RSA_WRAPPED_KEY).commit();

        FakeAndroidKeyStore.failRsaKeyGeneration = true;
        Start start = new Start(plain());
        ShadowPrompt.accept();
        assertTrue(start.ready.error.getMessage().contains("Keystore key generation failed"));

        FakeAndroidKeyStore.failRsaKeyGeneration = false;
        assertSwitches(plain());
    }

    private static void removeRsaKey() {
        assertTrue(FakeAndroidKeyStore.KEYS.keySet().removeIf(alias -> alias.contains("OAEP")));
    }

    @Test
    public void fromBiometric_unusableLeftoverKey_isReplaced() {
        switchToBiometrics();
        removeRsaKey();

        assertSwitches(plain());
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void fromBiometric_invalidatedKey_isStillReset() {
        switchToBiometrics();
        FakeAndroidKeyStore.invalidateAesKeys();

        assertEquals(Map.of(), new Start(plain()).readAll());
    }

    @Test
    public void fromBiometric_valuesCantBeSaved_nextCallTriesAgain() {
        switchToBiometrics();
        Start start = new Start(plain(), fullDiskFor("FlutterSecureStorage"));
        ShadowPrompt.accept();

        assertTrue(start.ready.error.getMessage().contains("Failed to commit encrypted data"));
        assertSwitches(biometric());
        assertSwitches(plain());
    }

    @Test
    public void withBackup_valuesCantBeSaved_keepsValuesInBothDirections() {
        assertNotNull(acceptedOnAFullDisk(BIOMETRIC_BACKUP));
        assertEquals(VALUES, new Start(plain()).readAll());

        assertSwitches(BIOMETRIC_BACKUP);
        assertNotNull(acceptedOnAFullDisk(BACKUP));
        assertSwitches(BACKUP);
    }

    private static Exception acceptedOnAFullDisk(FlutterSecureStorageConfig config) {
        Start start = new Start(config, fullDiskFor("FlutterSecureStorage"));
        ShadowPrompt.accept();
        return start.ready.error;
    }

    @Test
    public void withBackup_leftoverStatus_keepsValuesInBothDirections() {
        markers().edit().putString("FlutterSecureStorageBackupStatus", MigrationBackup.STATUS_COMPLETE).commit();
        assertSwitches(BIOMETRIC_BACKUP);

        markers().edit().putString("FlutterSecureStorageBackupStatus", MigrationBackup.STATUS_COMPLETE).commit();
        assertSwitches(BACKUP);
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void withBackup_appClosedAfterTheBackup_keepsValues() {
        SharedPreferences values = preferences("FlutterSecureStorage");
        createBackup();

        assertSwitches(BIOMETRIC_BACKUP);
        assertEquals(VALUES.size(), values.getAll().size());
        assertSwitches(biometric());
    }

    private static void createBackup() {
        MigrationBackup.createBackup(preferences("FlutterSecureStorage"), keys(), new NamespacedConfigSource(RuntimeEnvironment.getApplication(), "FlutterSecureStorage"),
                BIOMETRIC_BACKUP, BIOMETRIC_BACKUP.getSharedPreferencesKeyPrefix());
    }

    private static void write(Start start, String key, String value) {
        Outcome<Void> written = new Outcome<>();
        start.storage.write(start.storage.addPrefixToKey(key), value, written);
        assertTrue(written.succeeded);
    }

    @Test
    public void leftoverBackup_neverReplacesNewerValues() {
        createBackup();
        Start start = new Start(plain());
        write(start, "token", "changed later");
        write(start, "new", "written later");

        Map<String, String> expected = new HashMap<>(VALUES);
        expected.put("token", "changed later");
        expected.put("new", "written later");
        Start next = new Start(BIOMETRIC_BACKUP);
        ShadowPrompt.accept();
        assertEquals(expected, next.readAll());
        assertEquals(expected.size(), preferences("FlutterSecureStorage").getAll().size());
    }

    @Test
    public void leftoverBackup_withoutTheOption_countsAsValues() {
        createBackup();
        Start start = new Start(plain());
        write(start, "token", "changed later");
        start.storage.delete(start.storage.addPrefixToKey("pin"));

        Map<String, String> expected = Map.of("token", "changed later", "token_BACKUP", VALUES.get("token"), "pin_BACKUP", VALUES.get("pin"));
        Start next = new Start(biometric());
        ShadowPrompt.accept();
        assertEquals(expected, next.readAll());
    }

    @Test
    public void leftoverBackup_isUsedForUnreadableOriginals() {
        createBackup();
        preferences("FlutterSecureStorage").edit().putString(BIOMETRIC_BACKUP.getSharedPreferencesKeyPrefix() + "_token", "bm90IGVuY3J5cHRlZA==").commit();

        assertSwitches(BIOMETRIC_BACKUP);
        assertSwitches(biometric());
    }

    @Test
    public void leftoverBackup_isUsedForMissingValues() {
        createBackup();
        preferences("FlutterSecureStorage").edit().remove(BIOMETRIC_BACKUP.getSharedPreferencesKeyPrefix() + "_token").commit();

        assertSwitches(BIOMETRIC_BACKUP);
        assertSwitches(biometric());
    }

    @Test
    public void unreadableLeftoverBackup_isIgnored() {
        createBackup();
        preferences("FlutterSecureStorage").edit().putString(BIOMETRIC_BACKUP.getSharedPreferencesKeyPrefix() + "_token_BACKUP", "bm90IGVuY3J5cHRlZA==").commit();

        assertSwitches(BIOMETRIC_BACKUP);
        assertSwitches(biometric());
    }

    @Test
    public void withBackup_keyThatEndsInBackup_isKept() {
        write(new Start(plain()), "my_BACKUP", "a value of the app");
        Map<String, String> expected = new HashMap<>(VALUES);
        expected.put("my_BACKUP", "a value of the app");

        Start start = new Start(BIOMETRIC_BACKUP);
        ShadowPrompt.accept();
        assertEquals(expected, start.readAll());
    }

    @Test
    public void reset_clearsTheBackupStatus() {
        switchToBiometrics();
        markers().edit().putString("FlutterSecureStorageBackupStatus", MigrationBackup.STATUS_COMPLETE).commit();
        FakeAndroidKeyStore.invalidateAesKeys();

        assertEquals(Map.of(), new Start(plain()).readAll());
        assertNull(markers().getString("FlutterSecureStorageBackupStatus", null));
    }

    private static FlutterSecureStorageConfig namespace(FlutterSecureStorageConfig config) {
        return config.withStorageNamespace("work");
    }

    @Test
    public void withNamespace_deletesTheOldKeyAfterEachSwitch() {
        writeValues(namespace(plain()));
        assertEquals(Set.of("OAEP"), keysOfNamespace());

        assertSwitches(namespace(biometric()));
        assertEquals(Set.of("AES"), keysOfNamespace());
        assertSwitches(namespace(biometric()));

        assertSwitches(namespace(plain()));
        assertEquals(Set.of("OAEP"), keysOfNamespace());
        assertEquals(VALUES, new Start(namespace(plain())).readAll());
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    private static Set<String> keysOfNamespace() {
        Set<String> found = new TreeSet<>();
        for (String alias : FakeAndroidKeyStore.KEYS.keySet()) {
            if (alias.contains("work")) {
                found.add(alias.contains("OAEP") ? "OAEP" : "AES");
            }
        }
        return found;
    }

    @Test
    public void withNamespace_dismissed_keepsValuesInBothDirections() {
        writeValues(namespace(plain()));
        new Start(namespace(biometric()));
        ShadowPrompt.dismiss();
        assertEquals(VALUES, new Start(namespace(plain())).readAll());

        assertSwitches(namespace(biometric()));
        new Start(namespace(plain()));
        ShadowPrompt.dismiss();
        assertSwitches(namespace(biometric()));
    }

    @Test
    public void withNamespace_secondCallAfterTheOldKeyIsDeleted_keepsValues() {
        writeValues(namespace(plain()));
        assertSwitches(namespace(biometric()));

        Start first = new Start(namespace(plain()));
        Runnable accepted = ShadowPrompt.accepted();
        Start second = new Start(namespace(plain()));
        accepted.run();
        assertEquals(VALUES, first.readAll());

        ShadowPrompt.accept();
        assertNotNull(second.ready.error);
        assertEquals(VALUES, new Start(namespace(plain())).readAll());
    }

    @Test
    public void toBiometric_otherOptionsDuringThePrompt_dismissed_keepsValues() {
        Start start = new Start(biometric());
        Outcome<Void> other = new Outcome<>();
        start.storage.initialize(plain(), other);
        assertTrue(other.succeeded);
        ShadowPrompt.dismiss();

        assertDismissedAndKept(start);
        switchToBiometrics();
    }

    @Test
    public void toBiometric_otherOptionsDuringThePrompt_accepted_keepsValues() {
        Start start = new Start(biometric());
        start.storage.initialize(plain(), new Outcome<>());
        ShadowPrompt.accept();

        assertTrue(start.ready.error.getMessage().contains("Another call"));
        assertEquals(VALUES, new Start(plain()).readAll());
        switchToBiometrics();
    }

    @Test
    public void fromBiometric_otherOptionsDuringThePrompt_keepsValues() {
        switchToBiometrics();
        Start start = new Start(plain());
        Exception first = start.ready.error;
        Outcome<Void> cancelled = start.ready;
        start.call(biometric());

        assertNull(first);
        assertNotNull(cancelled.error);
        ShadowPrompt.accept();
        assertEquals(VALUES, start.readAll());
    }

    @Test
    public void toBiometric_secondStartWhileTheFirstIsCompleted_keepsValues() throws Exception {
        Start first = new Start(biometric());
        assertSecondStartWaits(biometric());
        assertEquals(VALUES, first.readAll());
        assertSwitches(biometric());
    }

    @Test
    public void fromBiometric_secondStartWhileTheFirstIsCompleted_keepsValues() throws Exception {
        writeValues(namespace(plain()));
        assertSwitches(namespace(biometric()));
        Start first = new Start(namespace(plain()));
        assertSecondStartWaits(namespace(plain()));
        assertEquals(VALUES, first.readAll());
        assertEquals(VALUES, new Start(namespace(plain())).readAll());
    }

    /** Accepts the open prompt, and starts another engine at the moment the biometric key is used. */
    private static void assertSecondStartWaits(FlutterSecureStorageConfig config) throws Exception {
        Outcome<Start> second = new Outcome<>();
        Thread otherEngine = new Thread(() -> second.onSuccess(new Start(config)));
        FakeAndroidKeyStore.duringAesUse = () -> {
            otherEngine.start();
            try {
                otherEngine.join(1000);
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
        };
        ShadowPrompt.accept();
        otherEngine.join();

        assertNull("the biometric key wasn't used", FakeAndroidKeyStore.duringAesUse);
        if (ShadowPrompt.open != null) {
            ShadowPrompt.accept();
        }
        assertEquals(VALUES, second.value.readAll());
    }

    @Test
    public void fromBiometric_screenLockRemoved_isStillReset() {
        switchToBiometrics();
        setScreenLock(false);
        FakeAndroidKeyStore.removeScreenLock();
        FakeAndroidKeyStore.failAesKeyGeneration = true; // Android 12 to 14 need a screen lock for this key.

        assertEquals(Map.of(), new Start(plain()).readAll());
    }

    @Test
    public void fromBiometric_keyLostAfterTheValuesWereSaved_keepsValues() {
        for (Runnable loseKey : new Runnable[]{FakeAndroidKeyStore::invalidateAesKeys, FakeAndroidKeyStore::removeScreenLock}) {
            switchToBiometrics();
            assertSwitches(plain());
            markers().edit().putString(KEY_MARKER, AES).commit();
            loseKey.run();

            assertEquals(VALUES, new Start(plain()).readAll());
        }
    }

    @Test
    public void fromBiometric_keyStoreBusy_keepsValues() {
        for (int version : new int[]{sdk, Build.VERSION_CODES.R}) {
            setAndroidVersion(version);
            switchToBiometrics();

            FakeAndroidKeyStore.failGetKey = true;
            assertNotNull(new Start(plain()).ready.error);

            FakeAndroidKeyStore.failGetKey = false;
            assertSwitches(plain());
        }
    }

    @Test
    public void toBiometric_screenLockRemovedAndSetAgain_needsOnePrompt() {
        switchToBiometrics();
        assertSwitches(plain());
        FakeAndroidKeyStore.removeScreenLock();

        switchToBiometrics();
        assertSwitches(biometric());
    }

    @Test
    public void android11_invalidatedKey_isReplacedOrReset() {
        setAndroidVersion(Build.VERSION_CODES.R);
        switchToBiometrics();
        assertSwitches(plain());
        FakeAndroidKeyStore.invalidateAesKeys();
        switchToBiometrics();
        assertSwitches(biometric());

        FakeAndroidKeyStore.invalidateAesKeys();
        assertEquals(Map.of(), new Start(plain()).readAll());
    }

    @Test
    public void rsaKeyFailsOnce_keepsValuesInBothDirections() {
        Start start = new Start(biometric());
        FakeAndroidKeyStore.rsaErrors = 1;
        ShadowPrompt.accept();
        assertEquals(VALUES, start.readAll());

        Start back = new Start(plain());
        FakeAndroidKeyStore.rsaErrors = 1;
        ShadowPrompt.accept();
        assertEquals(VALUES, back.readAll());
        assertEquals(0, FakeAndroidKeyStore.rsaErrors);
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void toBiometric_rsaKeyLost_isStillReset() {
        removeRsaKey();
        Start start = new Start(biometric());
        ShadowPrompt.accept();
        ShadowPrompt.accept();

        assertEquals(Map.of(), start.readAll());
    }

    /** A restored Android backup brings the files to the new device, but not the keys. */
    @Test
    public void fromBiometric_restoredToANewDevice_isStillReset() {
        switchToBiometrics();
        preferences("FlutterSecureStorage").edit().putString("__androidx_security_crypto_encrypted_prefs_key_keyset__", "left by version 10").commit();
        FakeAndroidKeyStore.KEYS.clear();

        assertEquals(Map.of(), new Start(plain()).readAll());
        writeValues(plain());
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void android11_screenLockRemoved_isStillReset() {
        setAndroidVersion(Build.VERSION_CODES.R);
        switchToBiometrics();
        setScreenLock(false);
        FakeAndroidKeyStore.removeScreenLock();

        assertEquals(Map.of(), new Start(plain()).readAll());
        writeValues(plain());
        assertEquals(VALUES, new Start(plain()).readAll());
    }

    @Test
    public void android11_leftoverKeyWithoutScreenLock_isReplaced() {
        setAndroidVersion(Build.VERSION_CODES.R);
        switchToBiometrics();
        assertSwitches(plain());
        setScreenLock(false);
        FakeAndroidKeyStore.removeScreenLock();

        assertEquals(VALUES, new Start(biometric()).readAll());
        assertEquals(VALUES, new Start(biometric()).readAll());
    }

    @Test
    public void toBiometric_lostKeyCantBeDeleted_keepsValues() {
        setAndroidVersion(Build.VERSION_CODES.R);
        switchToBiometrics();
        assertSwitches(plain());
        FakeAndroidKeyStore.invalidateAesKeys();

        FakeAndroidKeyStore.failDelete = true;
        Start start = new Start(biometric());
        assertTrue(start.ready.error.getMessage().startsWith("Failed to delete entry"));

        FakeAndroidKeyStore.failDelete = false;
        assertEquals(VALUES, new Start(plain()).readAll());
        switchToBiometrics();
    }

    @Test
    public void keptData_canBeGivenUp() {
        assertSwitches(FINGERPRINT_ONLY);
        FakeAndroidKeyStore.authenticatedWithPin = true;
        new Start(plain());
        ShadowPrompt.accept();

        assertEquals(Map.of(), new Start(config(FlutterSecureStorageConfig.PREF_OPTION_MIGRATE_ON_ALGORITHM_CHANGE, "false")).readAll());
        assertEquals(Map.of(), new Start(plain()).readAll());
        writeValues(plain());
        assertEquals(VALUES, new Start(plain()).readAll());
    }
}
