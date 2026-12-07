/*
* (C) 2026 Jack Lloyd
*     2026 René Meusel - Rohde & Schwarz Networks and Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/thread_local.h>  // NOLINT(misc-include-cleaner)

#if defined(BOTAN_THREAD_LOCAL_STORAGE_POSIX)

   #include <botan/exceptn.h>
   #include <pthread.h>

namespace Botan::OS {

void* create_thread_local_slot(void (*destroy)(void*)) {
   // The key object is allocated so the header need not know pthread_key_t,
   // which POSIX permits to be a struct type. It is deliberately never
   // deleted, see the documentation in thread_local.h.
   auto* slot = new pthread_key_t;  // NOLINT(*-owning-memory)

   const int rc = ::pthread_key_create(slot, destroy);
   if(rc != 0) {
      delete slot;  // NOLINT(*-owning-memory)
      throw System_Error("pthread_key_create failed", rc);
   }

   return slot;
}

void* get_thread_local_slot(void* slot) {
   return ::pthread_getspecific(*static_cast<const pthread_key_t*>(slot));
}

int set_thread_local_slot(void* slot, void* value) {
   return ::pthread_setspecific(*static_cast<const pthread_key_t*>(slot), value);
}

}  // namespace Botan::OS

#endif
