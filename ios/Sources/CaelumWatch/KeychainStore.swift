import Foundation
import Security

/// What the companion remembers between launches: the pairing
/// long-term key (one per flavour, in the Keychain), the cached
/// channel K secret, and small preferences (in UserDefaults, since
/// none of them are secret).
///
/// The long-term key is the one thing whose loss means pairing
/// again, and whose theft would let someone in Bluetooth range read
/// watch traffic, so it gets `AfterFirstUnlockThisDeviceOnly`: the
/// background Bluetooth wake can use it after the phone has been
/// unlocked once since boot, and it never leaves this device in a
/// backup.
public struct WatchPreferences: Codable, Equatable {
    /// The CoreBluetooth identifier of the chosen watch, for
    /// reconnecting without scanning. iOS has no list of bonded
    /// devices to pick from, so this is how a known watch is found
    /// again.
    public var peripheralIdentifier: UUID?
    public var watchName: String?
    /// Off until the user turns it on. With it off, a new message
    /// still vibrates the watch, but its text is not sent.
    public var previewsEnabled: Bool = false

    public init(peripheralIdentifier: UUID? = nil, watchName: String? = nil,
                previewsEnabled: Bool = false) {
        self.peripheralIdentifier = peripheralIdentifier
        self.watchName = watchName
        self.previewsEnabled = previewsEnabled
    }
}

public final class KeychainStore {
    public enum StoreError: Error {
        case keychain(OSStatus)
    }

    private let service: String
    private let defaults: UserDefaults
    private let preferencesKey: String

    public init(service: String = "im.caelum.watch",
                defaults: UserDefaults = .standard,
                preferencesKey: String = "im.caelum.watch.preferences") {
        self.service = service
        self.defaults = defaults
        self.preferencesKey = preferencesKey
    }

    // MARK: Long-term keys, one per flavour

    public func saveLongTermKey(_ key: Data, flavour: WatchFlavour) throws {
        try save(key, account: "long-term-key.\(flavour.rawValue)")
    }

    public func loadLongTermKey(flavour: WatchFlavour) -> Data? {
        load(account: "long-term-key.\(flavour.rawValue)")
    }

    public func deleteLongTermKey(flavour: WatchFlavour) {
        delete(account: "long-term-key.\(flavour.rawValue)")
    }

    public func isPaired(flavour: WatchFlavour) -> Bool {
        loadLongTermKey(flavour: flavour) != nil
    }

    // MARK: Cached channel K secret

    /// K is readable by any Bluetooth client in range, so caching it
    /// is a convenience, not a secret worth protecting harder than
    /// this. It lets the link come up even when a shell request
    /// times out, which the Android companion also relies on.
    public func saveChannelKey(_ key: Data) throws {
        try save(key, account: "channel-key")
    }

    public func loadChannelKey() -> Data? {
        load(account: "channel-key")
    }

    public func deleteChannelKey() {
        delete(account: "channel-key")
    }

    // MARK: Preferences

    public func loadPreferences() -> WatchPreferences {
        guard let data = defaults.data(forKey: preferencesKey),
              let preferences = try? JSONDecoder().decode(WatchPreferences.self, from: data)
        else {
            return WatchPreferences()
        }
        return preferences
    }

    public func savePreferences(_ preferences: WatchPreferences) {
        if let data = try? JSONEncoder().encode(preferences) {
            defaults.set(data, forKey: preferencesKey)
        }
    }

    /// Forget everything about the watch for one flavour: its
    /// long-term key, and the chosen device and preferences. The
    /// other flavour's pairing is its own and stays.
    public func forget(flavour: WatchFlavour) {
        deleteLongTermKey(flavour: flavour)
        deleteChannelKey()
        savePreferences(WatchPreferences())
    }

    // MARK: Keychain plumbing

    private func save(_ data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        var attributes = query
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] =
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw StoreError.keychain(status) }
    }

    private func load(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else {
            return nil
        }
        return item as? Data
    }

    private func delete(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}
