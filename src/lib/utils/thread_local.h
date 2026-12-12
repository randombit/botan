/*
* (C) 2026 Jack Lloyd
*     2026 René Meusel - Rohde & Schwarz Networks and Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_THREAD_LOCAL_H_
#define BOTAN_THREAD_LOCAL_H_

#include <botan/types.h>
#include <botan/internal/target_info.h>
#include <type_traits>

/*
* Thread-local storage is provided in one of three flavors:
*
* - BOTAN_THREAD_LOCAL_STORAGE_NATIVE  zero-cost wrapper around `thread_local`
* - BOTAN_THREAD_LOCAL_STORAGE_POSIX   uses POSIX thread-specific API
* - BOTAN_THREAD_LOCAL_STORAGE_NONE    a NOOP, if no threads are supported
*/

#if !defined(BOTAN_TARGET_OS_HAS_THREADS)
   #define BOTAN_THREAD_LOCAL_STORAGE_NONE
#elif defined(BOTAN_TARGET_OS_HAS_THREAD_LOCAL)
   #define BOTAN_THREAD_LOCAL_STORAGE_NATIVE
#elif defined(BOTAN_TARGET_OS_HAS_POSIX1)
   #define BOTAN_THREAD_LOCAL_STORAGE_POSIX
#else
   // clang-format off
   #error "No thread-local storage mechanism is available for this target. Consider disabling threads in your build configuration using `./configure.py --without-os-features=threads`"
   // clang-format on
#endif

#if defined(BOTAN_THREAD_LOCAL_STORAGE_POSIX)
   #include <botan/exceptn.h>
#endif

namespace Botan {

namespace detail {

template <typename T>
concept Usable_As_Thread_Local = std::is_default_constructible_v<T> && std::is_trivially_destructible_v<T>;

}  // namespace detail

#if defined(BOTAN_THREAD_LOCAL_STORAGE_NATIVE)

/**
* A per-thread value, to be declared as a namespace-scope singleton.
*
* Each thread observes its own value, which is value-initialized at its first
* use on that thread, and remains until the thread exits. The TagTypeT type
* must be distinct for every instance, since the thread_local keyword works
* on globally-scoped variables only, otherwise multiple Thread_Local<> instances
* would silently share the same static storage location.
*
* The wrapped type T must be trivially destructible, and remains accessible
* after the destruction of global objects.
*
* get() cannot throw on targets with the thread_local keyword. On targets using
* the POSIX fallback, it throws if the thread's value could not be allocated or
* stored (i.e. under out of memory conditions).
*/
template <detail::Usable_As_Thread_Local T, typename TagTypeT>
class Thread_Local final {
   public:
      Thread_Local() = default;

      Thread_Local(const Thread_Local&) = delete;
      Thread_Local& operator=(const Thread_Local&) = delete;
      Thread_Local(Thread_Local&&) = delete;
      Thread_Local& operator=(Thread_Local&&) = delete;
      ~Thread_Local() = default;

   public:
      T& get() { return m_value; }

      void set(T v) { m_value = v; }

   private:
      // NOLINTNEXTLINE(*-avoid-non-const-global-variables)
      static inline thread_local T m_value{};
};

#endif

#if defined(BOTAN_THREAD_LOCAL_STORAGE_POSIX)

namespace OS {

/// A thin wrapper around pthread_key_create(), throwing System_Error if the
/// slot could not be created.
void* create_thread_local_slot(void (*destroy)(void*));

/// Get this thread's value in the slot (pthread_getspecific).
void* get_thread_local_slot(void* slot);

/// Set this thread's value in the slot (pthread_setspecific), returning 0 on
/// success and otherwise the (nonzero) POSIX error code.
int set_thread_local_slot(void* slot, void* value);

}  // namespace OS

/**
* A per-thread value, to be declared as a namespace-scope singleton. This is a
* POSIX-based fallback for platforms without C++'s thread_local keyword.
*
* Each thread observes its own value, which is value-initialized at its first
* use on that thread, and remains until the thread exits. The TagTypeT type
* must be distinct for every instance, otherwise multiple Thread_Local<>
* instances would silently share the same static storage location on platforms
* that don't use this POSIX-based fallback.
*
* The wrapped type T must be trivially destructible as it is deliberately never
* destroyed by the Thread_Local wrapper. This wrapper is meant to be used as a
* namespace-scope singleton only.
*
* On targets using this POSIX fallback, get() might throw if the thread's value
* could not be allocated or stored (i.e. under out of memory conditions).
*/
template <detail::Usable_As_Thread_Local T, typename TagTypeT>
class Thread_Local final {
   public:
      Thread_Local() : m_slot(OS::create_thread_local_slot(&Thread_Local::destroy_cell)) {}

      Thread_Local(const Thread_Local&) = delete;
      Thread_Local& operator=(const Thread_Local&) = delete;
      Thread_Local(Thread_Local&&) = delete;
      Thread_Local& operator=(Thread_Local&&) = delete;
      ~Thread_Local() = default;

   public:
      /// Return this thread's value; allocated and value-initialized at its
      /// first use. Throws if the value could not be allocated or stored.
      T& get() {
         if(void* cell = OS::get_thread_local_slot(m_slot)) {
            return *static_cast<T*>(cell);
         }

         T* cell = new T{};  // NOLINT(*-owning-memory)

         if(const int rc = OS::set_thread_local_slot(m_slot, cell)) {
            delete cell;  // NOLINT(*-owning-memory)
            throw System_Error("pthread_setspecific failed", rc);
         }

         return *cell;
      }

      void set(T v) { get() = v; }

   private:
      static void destroy_cell(void* cell) noexcept {
         delete static_cast<T*>(cell);  // NOLINT(*-owning-memory)
      }

   private:
      // An opaque handle to the slot; deliberately never released
      void* m_slot;
};

#endif

#if defined(BOTAN_THREAD_LOCAL_STORAGE_NONE)

/**
* On platforms that don't support threads, Thread_Local<> is a no-op wrapper
* around a single shared value.
*/
template <detail::Usable_As_Thread_Local T, typename TagTypeT>
class Thread_Local final {
   public:
      Thread_Local() = default;

      Thread_Local(const Thread_Local&) = delete;
      Thread_Local& operator=(const Thread_Local&) = delete;
      Thread_Local(Thread_Local&&) = delete;
      Thread_Local& operator=(Thread_Local&&) = delete;
      ~Thread_Local() = default;

   public:
      T& get() { return m_value; }

      void set(T v) { m_value = v; }

   private:
      T m_value{};
};

#endif

}  // namespace Botan

#endif
