/*
 * Copyright (C) 2024 Square, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package okhttp3

/**
 * Named groups (also called supported groups) for TLS key exchange. These are negotiated via the
 * `supported_groups` TLS extension (RFC 8446, Section 4.2.7).
 *
 * Post-quantum key exchange algorithms like X25519MLKEM768 are negotiated through this extension,
 * not through cipher suites. This class allows OkHttp users to configure which named groups are
 * offered during the TLS handshake.
 *
 * **Not all named groups are supported on all platforms.** Named groups that require Java 20+ or
 * specific security providers (e.g. Conscrypt, BouncyCastle) may not be available. OkHttp will
 * silently skip named groups that the platform does not support.
 *
 * See [IANA TLS Supported Groups][iana_supported_groups] for the full registry.
 *
 * [iana_supported_groups]: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8
 */
class NamedGroup private constructor(
  /**
   * Returns the Java name of this named group as used by [javax.net.ssl.SSLParameters.setNamedGroups].
   */
  @get:JvmName("javaName") val javaName: String,
) {
  override fun toString(): String = javaName

  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is NamedGroup) return false
    return javaName == other.javaName
  }

  override fun hashCode(): Int = javaName.hashCode()

  companion object {
    /**
     * Holds interned instances. Guarded by NamedGroup.class.
     */
    private val INSTANCES = mutableMapOf<String, NamedGroup>()

    // Post-Quantum Hybrid Key Exchange
    /** X25519MLKEM768: Post-quantum hybrid key exchange combining X25519 and ML-KEM-768. */
    @JvmField val X25519_MLKEM768 = init("x25519_mlkem768")

    /** SecP256r1MLKEM768: Post-quantum hybrid key exchange combining secp256r1 and ML-KEM-768. */
    @JvmField val SECP256R1_MLKEM768 = init("secp256r1_mlkem768")

    /** MLKEM768: Post-quantum key exchange using ML-KEM-768 standalone. */
    @JvmField val MLKEM768 = init("mlkem768")

    /** MLKEM1024: Post-quantum key exchange using ML-KEM-1024 standalone. */
    @JvmField val MLKEM1024 = init("mlkem1024")

    // Elliptic Curve Groups
    /** X25519: Curve25519 Diffie-Hellman key exchange (RFC 7748). */
    @JvmField val X25519 = init("x25519")

    /** X448: Curve448 Diffie-Hellman key exchange (RFC 7748). */
    @JvmField val X448 = init("x448")

    /** secp256r1: NIST P-256 elliptic curve (RFC 8422). */
    @JvmField val SECP256R1 = init("secp256r1")

    /** secp384r1: NIST P-384 elliptic curve (RFC 8422). */
    @JvmField val SECP384R1 = init("secp384r1")

    /** secp521r1: NIST P-521 elliptic curve (RFC 8422). */
    @JvmField val SECP521R1 = init("secp521r1")

    // Finite Field Diffie-Hellman Groups
    /** ffdhe2048: 2048-bit finite field Diffie-Hellman group (RFC 7919). */
    @JvmField val FFDHE2048 = init("ffdhe2048")

    /** ffdhe3072: 3072-bit finite field Diffie-Hellman group (RFC 7919). */
    @JvmField val FFDHE3072 = init("ffdhe3072")

    /** ffdhe4096: 4096-bit finite field Diffie-Hellman group (RFC 7919). */
    @JvmField val FFDHE4096 = init("ffdhe4096")

    /** ffdhe6144: 6144-bit finite field Diffie-Hellman group (RFC 7919). */
    @JvmField val FFDHE6144 = init("ffdhe6144")

    /** ffdhe8192: 8192-bit finite field Diffie-Hellman group (RFC 7919). */
    @JvmField val FFDHE8192 = init("ffdhe8192")

    /**
     * Returns the [NamedGroup] with the given Java name. Creates a new instance if the name is
     * not recognized, allowing forward compatibility with new groups added to the platform.
     *
     * @param javaName the name used by Java APIs for this named group, as accepted by
     *     [javax.net.ssl.SSLParameters.setNamedGroups].
     */
    @JvmStatic
    @Synchronized
    fun forJavaName(javaName: String): NamedGroup {
      var result = INSTANCES[javaName]
      if (result == null) {
        result = NamedGroup(javaName)
        INSTANCES[javaName] = result
      }
      return result
    }

    private fun init(javaName: String): NamedGroup {
      val group = NamedGroup(javaName)
      INSTANCES[javaName] = group
      return group
    }
  }
}
