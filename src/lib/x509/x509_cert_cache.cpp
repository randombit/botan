/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/x509_cert_cache.h>

#include <botan/hash.h>
#include <algorithm>

namespace Botan {

X509_Certificate_Cache::X509_Certificate_Cache(size_t max_entries) : m_max_entries(max_entries) {}

X509_Certificate X509_Certificate_Cache::find_or_insert(std::span<const uint8_t> encoding) {
   if(m_max_entries == 0) {
      return X509_Certificate::parse_der(encoding);
   }

   // Hash the DER
   auto sha256 = HashFunction::create_or_throw("SHA-256");
   DER_Hash hash;
   sha256->update(encoding);
   sha256->final(hash.m_hash);

   // Check for a cache hit
   {
      const lock_guard_type<mutex_type> lock(m_mutex);
      if(const auto it = m_cache.find(hash); it != m_cache.end()) {
         it->second.last_used = ++m_lookups;
         return it->second.cert;
      }
   }

   // Deserialize the certificate
   auto cert = X509_Certificate::parse_der(encoding);

   // Lock again
   const lock_guard_type<mutex_type> lock(m_mutex);

   // Check for a cache hit (possibly racing with another thread)
   if(const auto it = m_cache.find(hash); it != m_cache.end()) {
      it->second.last_used = ++m_lookups;
      return it->second.cert;
   }

   // Evict the least recently used entry if required
   while(m_cache.size() >= m_max_entries) {
      // Linear scan is fine here, since the cache size is bounded and small
      const auto victim = std::min_element(m_cache.begin(), m_cache.end(), [](const auto& a, const auto& b) {
         return a.second.last_used < b.second.last_used;
      });
      m_cache.erase(victim);
   }

   // Add the newly deserialized cert to the cache
   const auto it = m_cache.emplace(hash, Entry{std::move(cert), ++m_lookups}).first;
   return it->second.cert;
}

}  // namespace Botan
