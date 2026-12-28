
FFI (C Binding)
========================================

.. versionadded:: 2.0.0

Botan's ffi module provides a C89 binding intended to be easily usable with other
language's foreign function interface (FFI) libraries. For instance the included
Python wrapper uses Python's ``ctypes`` module and the C89 API. This API is of
course also useful for programs written directly in C.

Code examples can be found in `the tests
<https://github.com/randombit/botan/blob/master/src/tests/test_ffi.cpp>`_ as
well as the implementations of the various `language bindings
<https://github.com/randombit/botan/wiki/Language-Bindings>`_. At the time of
this writing, the Python and Rust bindings are probably the most comprehensive.

Rules of Engagement
---------------------

Writing language bindings for C or C++ libraries is typically a tedious and
bug-prone experience. This FFI layer was designed to make the experience, if not
pleasant, at least straightforward.

* All objects manipulated by the API are opaque structs. Each struct is tagged
  with a 32-bit magic number which is unique to its type; accidentally passing
  the wrong object type to a function will result in a
  :cpp:enumerator:`BOTAN_FFI_ERROR_INVALID_OBJECT` error, instead of a crash or
  memory corruption.

* (Almost) all functions return an integer error code indicating success or
  failure. The exception is a small handful of version query functions, which
  are guaranteed to never fail. All functions returning errors use the same
  set of error codes.

* The set of types used is small and commonly supported: ``uint8_t`` arrays for
  binary data, ``size_t`` for lengths, and NULL-terminated UTF-8 encoded
  strings.

* No ownership of pointers crosses the boundary. If the library is producing
  output, it does so by either writing to a buffer that was provided by the
  application, or calling a view callback.

  In the first case, the application typically passes both an output buffer and
  a pointer to a length field. On entry, the length field should be set to the
  number of bytes available in the output buffer. If there is sufficient room,
  the output is written to the buffer, the actual number of bytes written is
  returned in the length field, and the function returns 0 (success). Otherwise,
  the number of bytes required is placed in the length parameter, and then
  :cpp:enumerator:`BOTAN_FFI_ERROR_INSUFFICIENT_BUFFER_SPACE` is returned.

  In most cases, for this style of function, there is also a function which
  allows querying the actual (or possibly upper bound) number of bytes in the
  function's output. For example calling :cpp:func:`botan_hash_output_length`
  allows the application to determine in advance the number of bytes that
  :cpp:func:`botan_hash_final` will want to write.

  In some situations, it is not possible to determine exactly what the output
  size of the function will be in advance. Here the FFI layer uses what it terms
  :ref:`view_functions`; callbacks that are allowed to view the entire output of
  the function, but once the callback returns, no further access is allowed.
  View functions are called with an opaque pointer provided by the application,
  which allows passing arbitrary context information.

Return Codes
---------------

Almost all functions in the Botan C interface return an ``int`` error code.  The
only exceptions are a handful of functions (like
:cpp:func:`botan_ffi_api_version`) which cannot fail in any circumstances.

The FFI functions return a non-negative integer (usually 0) to indicate success,
or a negative integer to represent an error. A few functions (like
:cpp:func:`botan_block_cipher_block_size`) return positive integers instead of
zero on success.

The error codes returned in certain error situations may change over time.  This
especially applies to very generic errors like
:cpp:enumerator:`BOTAN_FFI_ERROR_EXCEPTION_THROWN` and
:cpp:enumerator:`BOTAN_FFI_ERROR_UNKNOWN_ERROR`. For instance, before 2.8, setting
an invalid key length resulted in :cpp:enumerator:`BOTAN_FFI_ERROR_EXCEPTION_THROWN`
but now this is specially handled and returns
:cpp:enumerator:`BOTAN_FFI_ERROR_INVALID_KEY_LENGTH` instead.

The following enum values are defined in the FFI header:

.. cpp:enumerator:: BOTAN_FFI_SUCCESS = 0

   Generally returned to indicate success

.. cpp:enumerator:: BOTAN_FFI_INVALID_VERIFIER = 1

   Note this value is positive, but still represents an error condition.  In
   indicates that the function completed successfully, but the value provided
   was not correct. For example :cpp:func:`botan_bcrypt_is_valid` returns this
   value if the password did not match the hash.

.. cpp:enumerator:: BOTAN_FFI_ERROR_INVALID_INPUT = -1

   The input was invalid. (Currently this error return is not used.)

.. cpp:enumerator:: BOTAN_FFI_ERROR_BAD_MAC = -2

   While decrypting in an AEAD mode, the tag failed to verify.

.. cpp:enumerator:: BOTAN_FFI_ERROR_NO_VALUE = -3

   Given the context of the invocation no semantically reasonable value could
   be produced, any provided out-parameters must be ignored.

.. cpp:enumerator:: BOTAN_FFI_ERROR_INSUFFICIENT_BUFFER_SPACE = -10

   Functions which write a variable amount of space return this if the indicated
   buffer length was insufficient to write the data. In that case, the output
   length parameter is set to the size that is required.

.. cpp:enumerator:: BOTAN_FFI_ERROR_STRING_CONVERSION_ERROR = -11

   A string view function which attempts to convert a string to a specified
   charset, and fails, can use this function to indicate the error.

.. cpp:enumerator:: BOTAN_FFI_ERROR_EXCEPTION_THROWN = -20

   An exception was thrown while processing this request, but no further
   details are available.

   .. note::

      If the environment variable ``BOTAN_FFI_PRINT_EXCEPTIONS`` is set to any
      non-empty value, then any exception which is caught by the FFI layer will
      first print the exception message to stderr before returning an
      error. This is sometimes useful for debugging.

.. cpp:enumerator:: BOTAN_FFI_ERROR_OUT_OF_MEMORY = -21

   Memory allocation failed

.. cpp:enumerator:: BOTAN_FFI_ERROR_SYSTEM_ERROR = -22

   A system call failed

.. cpp:enumerator:: BOTAN_FFI_ERROR_INTERNAL_ERROR = -23

   An internal bug was encountered (please open a ticket on github)

.. cpp:enumerator:: BOTAN_FFI_ERROR_BAD_FLAG = -30

   A value provided in a `flag` variable was unknown.

.. cpp:enumerator:: BOTAN_FFI_ERROR_NULL_POINTER = -31

   A null pointer was provided as an argument where that is not allowed.

.. cpp:enumerator:: BOTAN_FFI_ERROR_BAD_PARAMETER = -32

   An argument did not match the function.

.. cpp:enumerator:: BOTAN_FFI_ERROR_KEY_NOT_SET = -33

   An object that requires a key normally must be keyed before use (eg before
   encrypting or MACing data). If this is not done, the operation will fail and
   return this error code.

.. cpp:enumerator:: BOTAN_FFI_ERROR_INVALID_KEY_LENGTH = -34

   An invalid key length was provided with a call to ``foo_set_key``.

.. cpp:enumerator:: BOTAN_FFI_ERROR_INVALID_OBJECT_STATE = -35

   An operation was invoked that makes sense for the object, but it is in the
   wrong state to perform it.

.. cpp:enumerator:: BOTAN_FFI_ERROR_OUT_OF_RANGE = -36

   Querying an enumerable value resulted in an "out of range" error. This error
   code may be used as the marker for the end of a value enumeration.

.. cpp:enumerator:: BOTAN_FFI_ERROR_NOT_IMPLEMENTED = -40

   This is returned if the functionality is not available for some reason.  For
   example if you call :cpp:func:`botan_hash_init` with a named hash function
   which is not enabled, this error is returned.

.. cpp:enumerator:: BOTAN_FFI_ERROR_INVALID_OBJECT = -50

   This is used if an object provided did not match the function.  For example
   calling :cpp:func:`botan_hash_destroy` on a ``botan_rng_t`` object will cause
   this error.

.. cpp:enumerator:: BOTAN_FFI_TPM_ERROR = -78

   An error occurred when performing TPM2 interactions.

.. cpp:enumerator:: BOTAN_FFI_ERROR_UNKNOWN_ERROR = -100

   Something bad happened, but we are not sure why or how.

Error values below -10000 are reserved for the application (these can be returned
from view functions).

Further information about the error that occurred is available via

.. cpp:function:: const char* botan_error_last_exception_message()

   .. versionadded:: 3.0.0

   Returns a static string stored in a thread local variable which contains
   the last exception message thrown.

   .. warning::
      This string buffer is overwritten on the next call to the FFI layer

Versioning
----------------------------------------

.. cpp:function:: uint32_t botan_ffi_api_version()

   Returns the version of the currently supported FFI API.  This is
   expressed in the form YYYYMMDD of the release date of this version
   of the API.

.. cpp:function:: int botan_ffi_supports_api(uint32_t version)

   Returns 0 iff the FFI version specified is supported by this
   library. Otherwise returns -1. The expression
   botan_ffi_supports_api(botan_ffi_api_version()) will always
   evaluate to 0. A particular version of the library may also support
   other (older) versions of the FFI API.

.. cpp:function:: const char* botan_version_string()

   Returns a free-form string describing the version.  The return
   value is a statically allocated string.

.. cpp:function:: uint32_t botan_version_major()

   Returns the major version of the library

.. cpp:function:: uint32_t botan_version_minor()

   Returns the minor version of the library

.. cpp:function:: uint32_t botan_version_patch()

   Returns the patch version of the library

.. cpp:function:: uint32_t botan_version_datestamp()

   Returns the date this version was released as an integer YYYYMMDD,
   or 0 if an unreleased version


FFI Versions
^^^^^^^^^^^^^

This maps the FFI API version to the first version of the library that
supported it.

============== ===================
FFI Version    Supported Starting
============== ===================
20270202       3.15.0
20261104       3.14.1
20260811       3.13.0
20260506       3.12.0
20260303       3.11.0
20250829       3.10.0
20250506       3.8.0
20240408       3.4.0
20231009       3.2.0
20230711       3.1.0
20230403       3.0.0
20210220       2.18.0
20191214       2.13.0
20180713       2.8.0
20170815       2.3.0
20170327       2.1.0
20150515       2.0.0
============== ===================

.. _view_functions:

View Functions
----------------------------------------

.. versionadded:: 3.0.0

Starting in Botan 3.0, certain functions were added which produce a "view".
That is instead of copying data to a user provided buffer, they instead invoke a
callback, passing the data that was requested. This avoids an issue where in
some cases it is not possible for the caller to know what the output length of
the FFI function will be. In these cases, the best they can do is set a large
length, invoke the function, and then accept that they may need to retry the
(potentially expensive) operation.

View functions avoid this by always providing the full data, and allowing
the caller to allocate memory as necessary to copy out the result, without
having to guess the length in advance.

In all cases the pointer passed to the view function is deallocated after
the view function returns, and should not be retained.

The view functions return an integer value; if they return non-zero, then the
overall FFI function will also return this integer. To avoid confusion when
mapping the errors, any error returns should either match Botan's FFI error
codes, or else use an integer value in the application reserved range.

.. cpp:type:: void* botan_view_ctx

   The application context, which is passed back to the view function.

.. cpp:type:: int (*botan_view_bin_fn)(botan_view_ctx view_ctx, const uint8_t* data, size_t len)

   A viewer of arbitrary binary data.

.. cpp:type:: int (*botan_view_str_fn)(botan_view_ctx view_ctx, const char* str, size_t len)

   A viewer of a null terminated C-style string. The length *includes* the null terminator byte.
   The string should be UTF-8 encoded, but in certain circumstances may not be.
   (Typically this would be due to a bug or oversight; please report the issue.)
   :cpp:enumerator:`BOTAN_FFI_ERROR_STRING_CONVERSION_ERROR` is reserved to allow the FFI
   call to indicate the problem, should it be unable to convert the data.

Utility Functions
----------------------------------------

.. const char* botan_error_description(int err)

   Return a string representation of the provided error code. If the error code
   is unknown, returns the string "Unknown error". The return values are static
   constant strings and should not be freed.

.. cpp:function:: int botan_constant_time_compare(const uint8_t* x, const uint8_t* y, size_t len)

   Returns 0 if `x[0..len] == y[0..len]`, -1 otherwise.

.. cpp:function:: int botan_hex_encode(const uint8_t* x, size_t len, char* out, uint32_t flags)

   Performs hex encoding of binary data in *x* of size *len* bytes.
   The output buffer *out* must be of at least *x*2* bytes in size.
   If *flags* contains ``BOTAN_FFI_HEX_LOWER_CASE``, hex encoding
   will only contain lower-case letters, upper-case letters otherwise.
   Returns 0 on success, 1 otherwise.

.. cpp:function:: int botan_hex_decode(const char* hex_str, size_t in_len, uint8_t* out, size_t* out_len)

   Hex decode some data

.. cpp:function:: int botan_is_shared(void* ffi_handle)

   Lets the application query if the ownership of the given ``ffi_handle`` may
   be shared internally. For instance, a ``botan_rng_t`` handle may be shared
   with a ``botan_tpm2_ctx_t`` object. For such handles, a call to
   ``botan_*_destroy`` may not actually destroy the internal object, but instead
   decrement a reference count only.

   Returns 1 if the handle can be shared internally, 0 otherwise

.. cpp:function:: int botan_use_count(void* ffi_handle)

   Lets the application query the current internal reference count of the passed
   ``ffi_handle``. Assuming no concurrent access, a return value of 1 means that
   the application is the sole owner and a call to ``botan_*_destroy()`` will
   destroy the underlying object.

   Returns the number of internal references to this handle

Random Number Generators
----------------------------------------

.. cpp:type:: opaque* botan_rng_t

   An opaque data type for a random number generator. Don't mess with it.

.. cpp:function:: int botan_rng_init(botan_rng_t* rng, const char* rng_type)

   Initialize a random number generator object from the given
   *rng_type*: "system" (or ``nullptr``): ``System_RNG``,
   "user": ``AutoSeeded_RNG``,
   "user-threadsafe": serialized ``AutoSeeded_RNG``,
   "null": ``Null_RNG`` (always fails),
   "hwrng" or "rdrand": ``Processor_RNG`` (if available)

.. cpp:function:: int botan_rng_init_custom(botan_rng_t* rng,\
                  const char* rng_name, void* context, \
                  int(* get_cb)(void* context, uint8_t* out, size_t out_len), \
                  int(* add_entropy_cb)(void* context, const uint8_t input[], size_t length), \
                  void(* destroy_cb)(void* context));

   .. versionadded:: 2.18.0

   Create a new custom RNG object, which will invoke the provided callbacks.
   Note that your custom RNG callbacks must remain callable for the lifetime
   of the RNG object. This lifetime might extend beyond a call to
   :cpp:func:`botan_rng_destroy` if the RNG handle is shared with another
   object, see :cpp:func:`botan_is_shared` and :cpp:func:`botan_use_count`.

.. cpp:function:: int botan_rng_get(botan_rng_t rng, uint8_t* out, size_t out_len)

   Get random bytes from a random number generator.

.. cpp:function:: int botan_rng_reseed(botan_rng_t rng, size_t bits)

   Reseeds the random number generator with *bits* number of bits
   from the `System_RNG`.

.. cpp:function:: int botan_rng_reseed_from_rng(botan_rng_t rng, botan_rng_t src, size_t bits)

   Reseeds the random number generator with *bits* number of bits
   taken from the given source RNG.

.. cpp:function:: int botan_rng_add_entropy(botan_rng_t rng, const uint8_t seed[], size_t len)

   Adds the provided seed material to the internal RNG state.

   This call may be ignored by certain RNG instances (such as RDRAND
   or, on some systems, the system RNG).

.. cpp:function:: int botan_rng_destroy(botan_rng_t rng)

   Destroy the object created by :cpp:func:`botan_rng_init`.

Block Ciphers
----------------------------------------

.. versionadded:: 2.1.0

This is a 'raw' interface to ECB mode block ciphers. Most applications
want the higher level cipher API which provides authenticated
encryption. This API exists as an escape hatch for applications which
need to implement custom primitives using a PRP.

.. cpp:type:: opaque* botan_block_cipher_t

   An opaque data type for a block cipher. Don't mess with it.

.. cpp:function:: int botan_block_cipher_init(botan_block_cipher_t* bc, const char* cipher_name)

   Create a new cipher mode object, `cipher_name` should be for example "AES-128" or "Threefish-512"

.. cpp:function:: int botan_block_cipher_block_size(botan_block_cipher_t bc)

   Return the block size of this cipher.

.. cpp:function:: int botan_block_cipher_name(botan_block_cipher_t cipher, \
                                              char* name, size_t* name_len)

   Return the name of this block cipher algorithm, which may nor may not exactly
   match what was passed to :cpp:func:`botan_block_cipher_init`.

.. cpp:function:: int botan_block_cipher_get_keyspec(botan_block_cipher_t cipher, \
                                                     size_t* out_minimum_keylength, \
                                                     size_t* out_maximum_keylength, \
                                                     size_t* out_keylength_modulo)

   Return the limits on the key which can be provided to this cipher. If any of the
   parameters are null, no output is written to that field. This allows retrieving only
   (say) the maximum supported keylength, if that is the only information needed.

.. cpp:function:: int botan_block_cipher_clear(botan_block_cipher_t bc)

   Clear the internal state (such as keys) of this cipher object, but do not deallocate it.

.. cpp:function:: int botan_block_cipher_set_key(botan_block_cipher_t bc, const uint8_t key[], size_t key_len)

   Set the cipher key, which is required before encrypting or decrypting.

.. cpp:function:: int botan_block_cipher_encrypt_blocks(botan_block_cipher_t bc, const uint8_t in[], uint8_t out[], size_t blocks)

   The key must have been set first with :cpp:func:`botan_block_cipher_set_key`.
   Encrypt *blocks* blocks of data stored in *in* and place the ciphertext into *out*.
   The two parameters may be the same buffer, but must not overlap.

.. cpp:function:: int botan_block_cipher_decrypt_blocks(botan_block_cipher_t bc, const uint8_t in[], uint8_t out[], size_t blocks)

   The key must have been set first with :cpp:func:`botan_block_cipher_set_key`.
   Decrypt *blocks* blocks of data stored in *in* and place the ciphertext into *out*.
   The two parameters may be the same buffer, but must not overlap.

.. cpp:function:: int botan_block_cipher_destroy(botan_block_cipher_t rng)

   Destroy the object created by :cpp:func:`botan_block_cipher_init`.


Hash Functions
----------------------------------------

.. cpp:type:: opaque* botan_hash_t

   An opaque data type for a hash. Don't mess with it.

.. cpp:function:: int botan_hash_init(botan_hash_t hash, const char* hash_name, uint32_t flags)

   Creates a hash of the given name, e.g., "SHA-384".

   Flags should always be zero in this version of the API.

.. cpp:function:: int botan_hash_destroy(botan_hash_t hash)

   Destroy the object created by :cpp:func:`botan_hash_init`.

.. cpp:function:: int botan_hash_name(botan_hash_t hash, char* name, size_t* name_len)

   Write the name of the hash function to the provided buffer.

.. cpp:function:: int botan_hash_copy_state(botan_hash_t* dest, const botan_hash_t source)

   Copies the state of the hash object to a new hash object.

.. cpp:function:: int botan_hash_clear(botan_hash_t hash)

   Reset the state of this object back to clean, as if no input has
   been supplied.

.. cpp:function:: int botan_hash_output_length(botan_hash_t hash, size_t* output_length)

   Return the output length of the hash function.

.. cpp:function:: int botan_hash_security_level(botan_hash_t hash, size_t* security_level)

   Return the estimated security level of the hash function, in bits, with
   respect to collision resistance. Returns zero for checksums and any hash
   where finding collisions is trivial.

.. cpp:function:: int botan_hash_update(botan_hash_t hash, const uint8_t* input, size_t len)

   Add input to the hash computation.

.. cpp:function:: int botan_hash_final(botan_hash_t hash, uint8_t out[])

   Finalize the hash and place the output in out. Exactly
   :cpp:func:`botan_hash_output_length` bytes will be written.

Message Authentication Codes
----------------------------------------
.. cpp:type:: opaque* botan_mac_t

    An opaque data type for a MAC. Don't mess with it, but do remember
    to set a random key first.

.. cpp:function:: int botan_mac_init(botan_mac_t* mac, const char* mac_name, uint32_t flags)

   Creates a MAC of the given name, e.g., "HMAC(SHA-384)".
   Flags should always be zero in this version of the API.

.. cpp:function:: int botan_mac_destroy(botan_mac_t mac)

   Destroy the object created by :cpp:func:`botan_mac_init`.

.. cpp:function:: int botan_mac_clear(botan_mac_t mac)

   Reset the state of this object back to clean, as if no key and input have
   been supplied.

.. cpp:function:: int botan_mac_output_length(botan_mac_t mac, size_t* output_length)

   Return the output length of the MAC.

.. cpp:function:: int botan_mac_set_key(botan_mac_t mac, const uint8_t* key, size_t key_len)

   Set the random key.

.. cpp:function:: int botan_mac_set_nonce(botan_mac_t mac, const uint8_t* key, size_t key_len)

   Set a nonce for the MAC. This is used for certain (relatively uncommon) MACs such as GMAC

.. cpp:function:: int botan_mac_update(botan_mac_t mac, uint8_t buf[], size_t len)

   Add input to the MAC computation.

.. cpp:function:: int botan_mac_final(botan_mac_t mac, uint8_t out[])

   Finalize the MAC and place the output in out. Exactly
   :cpp:func:`botan_mac_output_length` bytes will be written.

Symmetric Ciphers
----------------------------------------

.. cpp:type:: opaque* botan_cipher_t

    An opaque data type for a symmetric cipher object. Don't mess with it, but do remember
    to set a random key first. And please use an AEAD.

.. cpp:function:: int botan_cipher_init(botan_cipher_t* cipher, const char* cipher_name, uint32_t flags)

    Create a cipher object from a name such as "AES-256/GCM" or "Serpent/OCB".

    Flags is a bitfield; the low bitof ``flags`` specifies if encrypt or decrypt,
    ie use 0 for encryption and 1 for decryption.

.. cpp:function:: int botan_cipher_destroy(botan_cipher_t cipher)

.. cpp:function:: int botan_cipher_clear(botan_cipher_t hash)

.. cpp:function:: int botan_cipher_reset(botan_cipher_t cipher)

   Abandon the current message and retain the key. For stream ciphers that
   support IVs, call :cpp:func:`botan_cipher_start` with a non-empty IV before
   processing more data under this key. For stream ciphers without IVs,
   the stream position is unchanged.

.. cpp:function:: int botan_cipher_set_key(botan_cipher_t cipher, \
                  const uint8_t* key, size_t key_len)

.. cpp:function:: int botan_cipher_is_authenticated(botan_cipher_t cipher)

.. cpp:function:: int botan_cipher_requires_entire_message(botan_cipher_t cipher)

.. cpp:function:: int botan_cipher_get_tag_length(botan_cipher_t cipher, size_t* tag_len)

   Write the tag length of the cipher to ``tag_len``. This will be zero for non-authenticated
   ciphers.

.. cpp:function:: int botan_cipher_valid_nonce_length(botan_cipher_t cipher, size_t nl)

   Returns 1 if the nonce length is valid, or 0 otherwise. Returns -1 on error (such as
   the cipher object being invalid).

.. cpp:function:: int botan_cipher_get_default_nonce_length(botan_cipher_t cipher, size_t* nl)

   Return the default nonce length

.. cpp:function:: int botan_cipher_get_update_granularity(botan_cipher_t cipher, size_t* ug)

   Return the minimum update granularity, ie the size of a buffer that must be
   passed to :cpp:func:`botan_cipher_update`

.. cpp:function:: int botan_cipher_get_ideal_update_granularity(botan_cipher_t cipher, size_t* ug)

   Return the ideal update granularity, ie the size of a buffer that must be
   passed to :cpp:func:`botan_cipher_update` that maximizes performance.

   .. note::

      Using larger buffers than the value returned here is unlikely to hurt
      (within reason). Typically the returned value is a small multiple of the
      minimum granularity, with the multiplier depending on the algorithm and
      hardware support.

.. cpp:function:: int botan_cipher_set_associated_data(botan_cipher_t cipher, \
                                               const uint8_t* ad, size_t ad_len)

   Set associated data. Will fail unless the cipher is an AEAD.

.. cpp:function:: int botan_cipher_start(botan_cipher_t cipher, \
                                 const uint8_t* nonce, size_t nonce_len)

   Start processing a message using the provided nonce.

.. cpp:function:: int botan_cipher_update(botan_cipher_t cipher, \
                                  uint32_t flags, \
                                  uint8_t output[], \
                                  size_t output_size, \
                                  size_t* output_written, \
                                  const uint8_t input_bytes[], \
                                  size_t input_size, \
                                  size_t* input_consumed)

    Encrypt or decrypt data.

PBKDF
----------------------------------------

.. cpp:function:: int botan_pbkdf(const char* pbkdf_algo, \
                          uint8_t out[], size_t out_len, \
                          const char* passphrase, \
                          const uint8_t salt[], size_t salt_len, \
                          size_t iterations)

   Derive a key from a passphrase for a number of iterations
   using the given PBKDF algorithm, e.g., "PBKDF2(SHA-512)".

.. cpp:function:: int botan_pbkdf_timed(const char* pbkdf_algo, \
                                uint8_t out[], size_t out_len, \
                                const char* passphrase, \
                                const uint8_t salt[], size_t salt_len, \
                                size_t milliseconds_to_run, \
                                size_t* out_iterations_used)

   Derive a key from a passphrase using the given PBKDF algorithm,
   e.g., "PBKDF2(SHA-512)". If *out_iterations_used* is zero, instead the
   PBKDF is run until *milliseconds_to_run* milliseconds have passed.
   In this case, the number of iterations run will be written to
   *out_iterations_used*.

KDF
----------------------------------------

.. cpp:function:: int botan_kdf(const char* kdf_algo, \
                        uint8_t out[], size_t out_len, \
                        const uint8_t secret[], size_t secret_len, \
                        const uint8_t salt[], size_t salt_len, \
                        const uint8_t label[], size_t label_len)

   Derive a key using the given KDF algorithm, e.g., "SP800-56C".
   The derived key of length *out_len* bytes will be placed in *out*.

Multiple Precision Integers
----------------------------------------

.. versionadded:: 2.1.0

.. cpp:type:: opaque* botan_mp_t

   An opaque data type for a multiple precision integer. Don't mess with it.

.. cpp:function:: int botan_mp_init(botan_mp_t* mp)

   Initialize a ``botan_mp_t``. Initial value is zero, use `botan_mp_set_X` to load a value.

.. cpp:function:: int botan_mp_destroy(botan_mp_t mp)

   Free a ``botan_mp_t``

.. cpp:function:: int botan_mp_to_hex(botan_mp_t mp, char* out)

   Writes the hex encoding to the ``out`` parameter. This must point to a pre-allocated
   buffer of at least ``botan_mp_num_bytes(mp)*2 + 5`` bytes. Some number of bytes will
   be written, followed by a null terminator.

   .. warning::

      This function is error-prone to use since the caller is not able to specify the
      length of the buffer, so if insufficient space is allocated an overwrite will occur,
      instead of the function returning ``BOTAN_FFI_ERROR_INSUFFICIENT_BUFFER_SPACE`` as
      is typical for FFI. Prefer :cpp:func:`botan_mp_view_hex` which avoids this problem.

.. cpp:function:: int botan_mp_view_hex(botan_mp_t mp, botan_view_ctx ctx, botan_view_str_fn view)

   View the hex encoding of the integer.

.. cpp:function:: int botan_mp_to_str(botan_mp_t mp, uint8_t radix, char* out, size_t* out_len)

   The ``radix`` can currently be either 10 or 16. If ``radix`` is 16 this behaves
   identically to :cpp:func:`botan_mp_to_hex` with the addition that the output length is
   checked rather than assumed.

   .. note::

      Prefer using :cpp:func:`botan_mp_view_str`

.. cpp:function:: int botan_mp_view_str(botan_mp_t mp, uint8_t radix, botan_view_ctx ctx, botan_view_str_fn view)

   View the string encoding of the integer. The radix can currently be either 10 or 16.

.. cpp:function:: int botan_mp_set_from_int(botan_mp_t mp, int initial_value)

   Set ``botan_mp_t`` from an integer value.

.. cpp:function:: int botan_mp_set_from_mp(botan_mp_t dest, botan_mp_t source)

   Set ``botan_mp_t`` from another MP.

.. cpp:function:: int botan_mp_set_from_str(botan_mp_t dest, const char* str)

   Set ``botan_mp_t`` from a string. Leading prefix of "0x" is accepted.

.. cpp:function:: int botan_mp_num_bits(botan_mp_t n, size_t* bits)

   Return the size of ``n`` in bits.

.. cpp:function:: int botan_mp_num_bytes(botan_mp_t n, size_t* uint8_ts)

   Return the size of ``n`` in bytes.

.. cpp:function:: int botan_mp_to_bin(botan_mp_t mp, uint8_t vec[])

   Writes exactly ``botan_mp_num_bytes(mp)`` to ``vec``.

   Note that the sign of ``mp`` is ignored.

   .. note::

      Prefer :cpp:func:`botan_mp_view_bin`.

.. cpp:function:: int botan_mp_view_bin(botan_mp_t mp, botan_view_ctx ctx, botan_view_bin_fn view)

   View the big-endian byte encoding of the integer. Note that the sign of ``mp`` is ignored.

.. cpp:function:: int botan_mp_from_bin(botan_mp_t mp, const uint8_t vec[], size_t vec_len)

   Loads ``botan_mp_t`` from a binary vector (as produced by ``botan_mp_to_bin``).

.. cpp:function:: int botan_mp_is_negative(botan_mp_t mp)

   Return 1 if ``mp`` is negative, otherwise 0.

.. cpp:function:: int botan_mp_flip_sign(botan_mp_t mp)

   Flip the sign of ``mp``.

.. cpp:function:: int botan_mp_add(botan_mp_t result, botan_mp_t x, botan_mp_t y)

   Add two ``botan_mp_t`` and store the output in ``result``.

.. cpp:function:: int botan_mp_sub(botan_mp_t result, botan_mp_t x, botan_mp_t y)

   Subtract two ``botan_mp_t`` and store the output in ``result``.

.. cpp:function:: int botan_mp_mul(botan_mp_t result, botan_mp_t x, botan_mp_t y)

   Multiply two ``botan_mp_t`` and store the output in ``result``.

.. cpp:function:: int botan_mp_div(botan_mp_t quotient, botan_mp_t remainder, \
                           botan_mp_t x, botan_mp_t y)

   Divide ``x`` by ``y`` and store the output in ``quotient`` and ``remainder``.

.. cpp:function:: int botan_mp_mod_mul(botan_mp_t result, botan_mp_t x, botan_mp_t y, botan_mp_t mod)

   Set ``result`` to ``x`` times ``y`` modulo ``mod``.

.. cpp:function:: int botan_mp_equal(botan_mp_t x, botan_mp_t y)

   Return 1 if ``x`` is equal to ``y``, 0 if ``x`` is not equal to ``y``

.. cpp:function:: int botan_mp_is_zero(const botan_mp_t x)

   Return 1 if ``x`` is equal to zero, otherwise 0.

.. cpp:function:: int botan_mp_is_odd(const botan_mp_t x)

   Return 1 if ``x`` is odd, otherwise 0.

.. cpp:function:: int botan_mp_is_even(const botan_mp_t x)

   Return 1 if ``x`` is even, otherwise 0.

.. cpp:function:: int botan_mp_is_positive(const botan_mp_t x)

   Return 1 if ``x`` is greater than or equal to zero.

.. cpp:function:: int botan_mp_is_negative(const botan_mp_t x)

   Return 1 if ``x`` is less than zero.

.. cpp:function:: int botan_mp_to_uint32(const botan_mp_t x, uint32_t* val)

   If x fits in a 32-bit integer, set val to it and return 0. If x is out of
   range an error is returned.

.. cpp:function:: int botan_mp_cmp(int* result, botan_mp_t x, botan_mp_t y)

   Three way comparison: set result to -1 if ``x`` is less than ``y``,
   0 if ``x`` is equal to ``y``, and 1 if ``x`` is greater than ``y``.

.. cpp:function:: int botan_mp_swap(botan_mp_t x, botan_mp_t y)

   Swap two ``botan_mp_t`` values.

.. cpp:function:: int botan_mp_powmod(botan_mp_t out, botan_mp_t base, botan_mp_t exponent, botan_mp_t modulus)

   Modular exponentiation.

.. cpp:function:: int botan_mp_lshift(botan_mp_t out, botan_mp_t in, size_t shift)

   Left shift by specified bit count, place result in ``out``.

.. cpp:function:: int botan_mp_rshift(botan_mp_t out, botan_mp_t in, size_t shift)

   Right shift by specified bit count, place result in ``out``.

.. cpp:function:: int botan_mp_mod_inverse(botan_mp_t out, botan_mp_t in, botan_mp_t modulus)

   Compute modular inverse. If no modular inverse exists (for instance because ``in`` and
   ``modulus`` are not relatively prime), then sets ``out`` to 0.

.. cpp:function:: int botan_mp_rand_bits(botan_mp_t rand_out, botan_rng_t rng, size_t bits)

   Create a random ``botan_mp_t`` of the specified bit size.

.. cpp:function:: int botan_mp_rand_range(botan_mp_t rand_out, botan_rng_t rng, \
                                  botan_mp_t lower_bound, botan_mp_t upper_bound)

   Create a random ``botan_mp_t`` within the provided range.

.. cpp:function:: int botan_mp_gcd(botan_mp_t out, botan_mp_t x, botan_mp_t y)

   Compute the greatest common divisor of ``x`` and ``y``.

.. cpp:function:: int botan_mp_is_prime(botan_mp_t n, botan_rng_t rng, size_t test_prob)

   Test if ``n`` is prime. The algorithm used (Miller-Rabin) is probabilistic,
   set ``test_prob`` to the desired assurance level. For example if
   ``test_prob`` is 64, then sufficient Miller-Rabin iterations will run to
   assure there is at most a ``1/2**64`` chance that ``n`` is composite.

.. cpp:function:: int botan_mp_get_bit(botan_mp_t n, size_t bit)

   Returns 0 if the specified bit of ``n`` is not set, 1 if it is set.

.. cpp:function:: int botan_mp_set_bit(botan_mp_t n, size_t bit)

   Set the specified bit of ``n``

.. cpp:function:: int botan_mp_clear_bit(botan_mp_t n, size_t bit)

   Clears the specified bit of ``n``


Password Hashing
----------------------------------------

.. cpp:function:: int botan_bcrypt_generate(uint8_t* out, size_t* out_len, \
                                    const char* password, \
                                    botan_rng_t rng, \
                                    size_t work_factor, \
                                    uint32_t flags)

   Create a password hash using Bcrypt.
   The output buffer *out* should be of length 64 bytes.
   The output is formatted bcrypt $2a$...

.. cpp:function:: int botan_bcrypt_is_valid(const char* pass, const char* hash)

   Check a previously created password hash.  Returns
   :cpp:enumerator:`BOTAN_FFI_SUCCESS` if if this password/hash
   combination is valid, :cpp:enumerator:`BOTAN_FFI_INVALID_VERIFIER`
   if the combination is not valid (but otherwise well formed),
   negative on error.


Object Identifiers
----------------------------------------

.. versionadded:: 3.8.0

.. cpp:type:: opaque* botan_asn1_oid_t

   An opaque data type for an object identifier. Don't mess with it.

.. cpp:function:: int botan_oid_destroy(botan_asn1_oid_t oid)

   Destroy an object.

.. cpp:function:: int botan_oid_from_string(botan_asn1_oid_t* oid, const char* oid_str)

   Create an OID from a string, either dot notation (e.g. '1.2.3.4') or a registered name (e.g. 'RSA')

.. cpp:function:: int botan_oid_register(botan_asn1_oid_t oid, const char* name)

   Register an OID so that it may later be retrieved by name

.. cpp:function:: int botan_oid_view_string(botan_asn1_oid_t oid, botan_view_ctx ctx, botan_view_str_fn view)

   View the OID in dot notation

.. cpp:function:: int botan_oid_view_name(botan_asn1_oid_t oid, botan_view_ctx ctx, botan_view_str_fn view)

   View the OID as a name if it has one, otherwise as dot notation

.. cpp:function:: int botan_oid_equal(botan_asn1_oid_t a, botan_asn1_oid_t b)

   Three way comparison: set result to -1 if ``a`` is less than ``b``,
   0 if ``a`` is equal to ``b``, and 1 if ``a`` is greater than ``b``.

.. cpp:function:: int botan_oid_cmp(int* result, botan_asn1_oid_t a, botan_asn1_oid_t b)

   Return 1 if ``a`` is equal to ``b``, 0 if ``a`` is not equal to ``b``


EC Groups
----------------------------------------

.. versionadded:: 3.8.0

.. cpp:type:: opaque* botan_ec_group_t

   An opaque data type for an EC Group. Don't mess with it.

.. cpp:function:: int botan_ec_group_destroy(botan_ec_group_t oid)

   Destroy an object.

.. cpp:function:: int botan_ec_group_supports_application_specific_group(int* out)

   Checks if in this build configuration it is possible to register an application specific elliptic curve,
   and sets ``out`` to 1 if so, 0 otherwise.

.. cpp:function:: int botan_ec_group_supports_named_group(const char* name, int* out)

   Checks if in this build configuration botan_ec_group_from_name(group_ptr, name) will succeed,
   and sets ``out`` to 1 if so, 0 otherwise.

.. cpp:function:: int botan_ec_group_from_params(botan_ec_group_t* ec_group, \
                               botan_asn1_oid_t oid, \
                               botan_mp_t p, \
                               botan_mp_t a, \
                               botan_mp_t b, \
                               botan_mp_t base_x, \
                               botan_mp_t base_y, \
                               botan_mp_t order)

   Create a new EC Group from the given parameters.

   .. warning::
      Use only elliptic curve parameters you trust.

.. cpp:function:: int botan_ec_group_from_ber(botan_ec_group_t* ec_group, const uint8_t* ber, size_t ber_len)

   Decode a BER encoded ECC domain parameter set

.. cpp:function:: int botan_ec_group_from_pem(botan_ec_group_t* ec_group, const char* pem)

   Initialize an EC Group from the PEM/ASN.1 encoding

.. cpp:function:: int botan_ec_group_from_oid(botan_ec_group_t* ec_group, botan_asn1_oid_t oid)

   Initialize an EC Group from a group named by an object identifier

.. cpp:function:: int botan_ec_group_from_name(botan_ec_group_t* ec_group, const char* name)

   Initialize an EC Group from a common group name (eg "secp384r1")

.. cpp:function:: int botan_ec_group_unregister(botan_asn1_oid_t oid)

   Unregister a previously registered group. Returns 1 if the group was found and unregistered, else 0.

   Using this is discouraged for normal use. This is only useful or necessary if
   you are registering a very large number of distinct groups, and need to worry about memory constraints.

.. cpp:function:: int botan_ec_group_view_der(botan_ec_group_t ec_group, botan_view_ctx ctx, botan_view_bin_fn view)

   View an EC Group in DER encoding

.. cpp:function:: int botan_ec_group_view_pem(botan_ec_group_t ec_group, botan_view_ctx ctx, botan_view_str_fn view)

   View an EC Group in PEM encoding

.. cpp:function:: int botan_ec_group_get_curve_oid(botan_asn1_oid_t* oid, botan_ec_group_t ec_group)

   Get the curve OID of an EC Group

.. cpp:function:: int botan_ec_group_get_p(botan_mp_t* p, botan_ec_group_t ec_group)

   Get the prime modulus of the field

.. cpp:function:: int botan_ec_group_get_a(botan_mp_t* a, botan_ec_group_t ec_group)

   Get the a parameter of the elliptic curve equation

.. cpp:function:: int botan_ec_group_get_b(botan_mp_t* b, botan_ec_group_t ec_group)

   Get the b parameter of the elliptic curve equation

.. cpp:function:: int botan_ec_group_get_g_x(botan_mp_t* g_x, botan_ec_group_t ec_group)

   Get the x coordinate of the base point

.. cpp:function:: int botan_ec_group_get_g_y(botan_mp_t* g_y, botan_ec_group_t ec_group)

   Get the y coordinate of the base point

.. cpp:function:: int botan_ec_group_get_order(botan_mp_t* order, botan_ec_group_t ec_group)

   Get the order of the base point

.. cpp:function:: int botan_ec_group_equal(botan_ec_group_t curve1, botan_ec_group_t curve2)

   Return 1 if ``curve1`` is equal to ``curve2``, 0 if ``curve1`` is not equal to ``curve2``


EC Points and Scalars
----------------------------------------

.. versionadded:: 3.12.0

.. cpp:type:: opaque* botan_ec_scalar_t

   An opaque data type for an EC Scalar. Don't mess with it.

.. cpp:type:: opaque* botan_ec_point_t

   An opaque data type for an EC Point. Don't mess with it.

.. cpp:function:: int botan_ec_scalar_destroy(botan_ec_scalar_t ec_scalar)

   Destroy an object.

.. cpp:function:: int botan_ec_scalar_random(botan_ec_scalar_t* ec_scalar, botan_ec_group_t ec_group, botan_rng_t rng);

   Create a scalar with a random value.

.. cpp:function:: int botan_ec_scalar_from_mp(botan_ec_scalar_t* ec_scalar, botan_ec_group_t ec_group, botan_mp_t mp);

   Convert from an MPI to a scalar.

.. cpp:function:: int botan_ec_scalar_to_mp(botan_ec_scalar_t ec_scalar, botan_mp_t* mp)

   Convert from a scalar to an MPI.

.. cpp:function:: int botan_ec_scalar_get_group(botan_ec_scalar_t ec_scalar, botan_ec_group_t* ec_group)

   Get the group associated with this scalar.

.. cpp:function:: int botan_ec_point_destroy(botan_ec_point_t ec_point)

   Destroy an object.

.. cpp:function:: int botan_ec_point_identity(botan_ec_point_t* ec_point, botan_ec_group_t ec_group);

   Create a point set to the identity element of the group.

.. cpp:function:: int botan_ec_point_generator(botan_ec_point_t* ec_point, botan_ec_group_t ec_group);

   Create a point set to the standard group generator.

.. cpp:function:: int botan_ec_point_from_xy(botan_ec_point_t* ec_point, botan_ec_group_t ec_group, botan_mp_t x, botan_mp_t y);

   Create a point from a pair (x,y) of integers.
   The integers must be within the field and must satisfy the curve equation.

.. cpp:function:: int botan_ec_point_from_bytes(botan_ec_point_t* ec_point, \
                              botan_ec_group_t ec_group, \
                              const uint8_t* bytes, \
                              size_t bytes_len);

   Create a point from a SEC1 compressed or uncompressed format.

.. cpp:function:: int botan_ec_point_view_x_bytes(botan_ec_point_t ec_point, botan_view_ctx ctx, botan_view_bin_fn view);

   View the fixed length encoding of the affine x coordinate.

.. cpp:function:: int botan_ec_point_view_y_bytes(botan_ec_point_t ec_point, botan_view_ctx ctx, botan_view_bin_fn view);

   View the fixed length encoding of the affine y coordinate.

.. cpp:function:: int botan_ec_point_view_xy_bytes(botan_ec_point_t ec_point, botan_view_ctx ctx, botan_view_bin_fn view);

   View the fixed length encoding of the affine x and y coordinates.

.. cpp:function:: int botan_ec_point_view_uncompressed(botan_ec_point_t ec_point, botan_view_ctx ctx, botan_view_bin_fn view);

   View the fixed length SEC1 uncompressed encoding.

.. cpp:function:: int botan_ec_point_view_compressed(botan_ec_point_t ec_point, botan_view_ctx ctx, botan_view_bin_fn view);

   View the fixed length SEC1 compressed encoding.

.. cpp:function:: int botan_ec_point_to_mp_xy(botan_ec_point_t ec_point, botan_mp_t* x, botan_mp_t* y)

   Convert from a point to a pair of (x,y) MPIs.

.. cpp:function:: int botan_ec_point_get_group(botan_ec_point_t ec_point, botan_ec_group_t* ec_group)

   Get the group associated with this point.

.. cpp:function:: int botan_ec_point_is_identity(botan_ec_point_t ec_point);

   Returns 1 if ``ec_point`` is equal to the group's identity element, otherwise 0.

.. cpp:function:: int botan_ec_point_equal(botan_ec_point_t x, botan_ec_point_t y);

   Returns 1 if ``x`` == ``y``, otherwise 0.

.. cpp:function:: int botan_ec_point_negate(botan_ec_point_t* result, botan_ec_point_t ec_point);

   Negates the provided point.

.. cpp:function:: int botan_ec_point_add(botan_ec_point_t* result, botan_ec_point_t x, botan_ec_point_t y);

   Computes ``x`` + ``y``.

.. cpp:function:: int botan_ec_point_mul(botan_ec_point_t* result, \
                       botan_ec_point_t ec_point, \
                       botan_ec_scalar_t ec_scalar, \
                       botan_rng_t rng);

   Multiplies ``ec_point`` by the given ``ec_scalar``.

Public Key Creation, Import and Export
----------------------------------------

.. cpp:type:: opaque* botan_privkey_t

   An opaque data type for a private key that may be shared with other handles.
   Don't mess with it.

.. cpp:function:: int botan_privkey_destroy(botan_privkey_t key)

   Destroys the private key object if no other handle holds a reference to this
   private key.

.. cpp:function:: int botan_privkey_create(botan_privkey_t* key, \
                                   const char* algo_name, \
                                   const char* algo_params, \
                                   botan_rng_t rng)

.. cpp:function:: int botan_ec_privkey_create(botan_privkey_t* key, \
                                   const char* algo_name, \
                                   botan_ec_group_t ec_group, \
                                   botan_rng_t rng)

.. cpp:function:: int botan_privkey_create_rsa(botan_privkey_t* key, botan_rng_t rng, size_t n_bits)

   Create an RSA key of the given size

.. cpp:function:: int botan_privkey_create_ecdsa(botan_privkey_t* key, botan_rng_t rng, const char* curve)

   Create a ECDSA key of using a named curve

.. cpp:function:: int botan_privkey_create_ecdh(botan_privkey_t* key, botan_rng_t rng, const char* curve)

   Create a ECDH key of using a named curve

.. cpp:function:: int botan_privkey_create_mceliece(botan_privkey_t* key, botan_rng_t rng, size_t n, size_t t)

   Create a McEliece key using one of the supported deprecated parameter sets.
   See :ref:`mceliece` for details.

   .. warning::

      This McEliece implementation is deprecated and will be removed in a future major release.
      Prefer the newer, widely implemented and standardized, Classic McEliece.

.. cpp:function:: int botan_privkey_create_dh(botan_privkey_t* key, botan_rng_t rng, const char* params)

   Create a finite field Diffie-Hellman key using the specified named group, for example
   "modp/ietf/3072".

.. cpp:function:: int botan_privkey_load(botan_privkey_t* key, botan_rng_t rng, \
                                 const uint8_t bits[], size_t len, \
                                 const char* password)

   Load a private key. If the key is encrypted, ``password`` will be
   used to attempt decryption.

.. cpp:function:: int botan_privkey_export(botan_privkey_t key, \
                                   uint8_t out[], size_t* out_len, \
                                   uint32_t flags)

   Export a private key. If flags is 1 then PEM format is used.

.. cpp:function:: int botan_privkey_view_encrypted_der(botan_privkey_t key, \
        botan_rng_t rng, \
        const char* passphrase, \
        const char* cipher_algo, \
        const char* pbkdf_hash, \
        size_t pbkdf_iterations, \
        botan_view_ctx ctx, \
        botan_view_bin_fn view)

     View the encrypted DER private key. In this version the number of PKBDF2
     iterations is specified.

     Set cipher_algo and pbkdf_hash to NULL to select defaults.

.. cpp:function:: int botan_privkey_view_encrypted_der_timed(botan_privkey_t key, \
        botan_rng_t rng, \
        const char* passphrase, \
        const char* cipher_algo, \
        const char* pbkdf_hash, \
        size_t pbkdf_runtime_msec, \
        botan_view_ctx ctx, \
        botan_view_bin_fn view)

     View the encrypted DER private key. In this version the desired PBKDF runtime
     is specified in milliseconds.

     Set cipher_algo and pbkdf_hash to NULL to select defaults.

.. cpp:function:: int botan_privkey_view_encrypted_pem(botan_privkey_t key, \
        botan_rng_t rng, \
        const char* passphrase, \
        const char* cipher_algo, \
        const char* pbkdf_hash, \
        size_t pbkdf_iterations, \
        botan_view_ctx ctx, \
        botan_view_str_fn view)

     View the encrypted PEM private key. In this version the number of PKBDF2
     iterations is specified.

     Set cipher_algo and pbkdf_hash to NULL to select defaults.

.. cpp:function:: int botan_privkey_view_encrypted_pem_timed(botan_privkey_t key, \
        botan_rng_t rng, \
        const char* passphrase, \
        const char* cipher_algo, \
        const char* pbkdf_hash, \
        size_t pbkdf_runtime_msec, \
        botan_view_ctx ctx, \
        botan_view_str_fn view)

     View the encrypted PEM private key. In this version the desired PBKDF runtime
     is specified in milliseconds.

     Set cipher_algo and pbkdf_hash to NULL to select defaults.

.. cpp:function:: int botan_privkey_view_der(botan_privkey_t key, \
      botan_view_ctx ctx, botan_view_bin_fn view)

   View the unencrypted DER encoding of the private key

.. cpp:function:: int botan_privkey_view_pem(botan_privkey_t key, \
      botan_view_ctx ctx, botan_view_str_fn view)

   View the unencrypted PEM encoding of the private key

.. cpp:function:: int botan_privkey_view_raw(botan_privkey_t key, \
      botan_view_ctx ctx, botan_view_str_fn view)

   View the unencrypted canonical raw encoding of the private key
   This might not be defined for all key types and throw in that case.

.. cpp:function:: int botan_privkey_export_encrypted(botan_privkey_t key, \
                                             uint8_t out[], size_t* out_len, \
                                             botan_rng_t rng, \
                                             const char* passphrase, \
                                             const char* encryption_algo, \
                                             uint32_t flags)

   Deprecated, use ``botan_privkey_export_encrypted_msec`` or ``botan_privkey_export_encrypted_iter``

.. cpp:function:: int botan_privkey_export_encrypted_pbkdf_msec(botan_privkey_t key, \
                                                        uint8_t out[], size_t* out_len, \
                                                        botan_rng_t rng, \
                                                        const char* passphrase, \
                                                        uint32_t pbkdf_msec_runtime, \
                                                        size_t* pbkdf_iterations_out, \
                                                        const char* cipher_algo, \
                                                        const char* pbkdf_hash, \
                                                        uint32_t flags);

    Encrypt a key, running the key derivation function for ``pbkdf_msec_runtime`` milliseconds.
    Returns the number of iterations used in ``pbkdf_iterations_out``.

    ``cipher_algo`` must specify a CBC mode cipher (such as "AES-128/CBC") or as
    a Botan-specific extension a GCM mode may be used.

.. cpp:function:: int botan_privkey_export_encrypted_pbkdf_iter(botan_privkey_t key, \
                                                        uint8_t out[], size_t* out_len, \
                                                        botan_rng_t rng, \
                                                        const char* passphrase, \
                                                        size_t pbkdf_iterations, \
                                                        const char* cipher_algo, \
                                                        const char* pbkdf_hash, \
                                                        uint32_t flags);

   Encrypt a private key. The PBKDF function runs for the specified number of iterations.
   At least 100,000 is recommended.

.. cpp:function:: int botan_privkey_export_pubkey(botan_pubkey_t* out, botan_privkey_t in)

.. cpp:function:: int botan_privkey_get_field(botan_mp_t output, \
                                      botan_privkey_t key, \
                                      const char* field_name)

    Read an algorithm specific field from the private key object, placing it into output.
    For example "p" or "q" for RSA keys, or "x" for DSA keys or ECC keys.

.. cpp:function:: int botan_privkey_oid(botan_asn1_oid_t* oid, botan_privkey_t key)

   Get the key's associated OID.

.. cpp:function:: int botan_privkey_stateful_operation(botan_privkey_t key, int* out)

   Sets ``out`` to 1 for a :ref:`stateful key <stateful_signatures>` and to 0
   otherwise.

.. cpp:function:: int botan_privkey_remaining_operations(botan_privkey_t key, uint64_t* out)

   Set ``out`` to the number of remaining operations.
   If the key is not stateful, an error will be returned.

.. cpp:type:: opaque* botan_pubkey_t

   An opaque data type for a public key. Don't mess with it.

.. cpp:function:: int botan_pubkey_load_der(botan_pubkey_t* key, const uint8_t der[], size_t der_len)

   .. versionadded:: 3.15.0

   Load a DER encoded SubjectPublicKeyInfo. The input must be exactly one
   SubjectPublicKeyInfo, with no trailing data.

.. cpp:function:: int botan_pubkey_load_pem(botan_pubkey_t* key, const char* pem, size_t pem_len)

   .. versionadded:: 3.15.0

   Load a PEM encoded SubjectPublicKeyInfo. The input need not be NUL
   terminated. It must contain exactly one object with the label ``PUBLIC
   KEY``. Text around it and other kinds of PEM object are ignored.

.. cpp:function:: int botan_pubkey_load(botan_pubkey_t* key, const uint8_t bits[], size_t len)

   Load a SubjectPublicKeyInfo in either DER or PEM, guessing which it was given.

   .. deprecated:: 3.15.0

      Use :cpp:func:`botan_pubkey_load_der` or :cpp:func:`botan_pubkey_load_pem`.

.. cpp:function:: int botan_pubkey_export(botan_pubkey_t key, uint8_t out[], size_t* out_len, uint32_t flags)

.. cpp:function:: int botan_pubkey_view_der(botan_pubkey_t key, \
      botan_view_ctx ctx, botan_view_bin_fn view)

   View the DER encoding of the public key

.. cpp:function:: int botan_pubkey_view_pem(botan_pubkey_t key, \
      botan_view_ctx ctx, botan_view_str_fn view)

   View the PEM encoding of the public key

.. cpp:function:: int botan_pubkey_view_raw(botan_pubkey_t key, \
      botan_view_ctx ctx, botan_view_bin_fn view)

   View the canonical raw encoding of the public key.
   This may not be defined for all public key types and throw.

.. cpp:function:: int botan_pubkey_algo_name(botan_pubkey_t key, char out[], size_t* out_len)

.. cpp:function:: int botan_pubkey_estimated_strength(botan_pubkey_t key, size_t* estimate)

.. cpp:function:: int botan_pubkey_fingerprint(botan_pubkey_t key, const char* hash, \
                                       uint8_t out[], size_t* out_len)

.. cpp:function:: int botan_pubkey_destroy(botan_pubkey_t key)

.. cpp:function:: int botan_pubkey_get_field(botan_mp_t output, \
                                     botan_pubkey_t key, \
                                     const char* field_name)

    Read an algorithm specific field from the public key object, placing it into output.
    For example "n" or "e" for RSA keys or "p", "q", "g", and "y" for DSA keys.

.. cpp:function:: int botan_pubkey_oid(botan_asn1_oid_t* oid, botan_privkey_t key)

   Get the key's associated OID.

RSA specific functions
----------------------------------------

.. note::
   These functions are deprecated. Instead use :cpp:func:`botan_privkey_get_field`
   and :cpp:func:`botan_pubkey_get_field`.

.. cpp:function:: int botan_privkey_rsa_get_p(botan_mp_t p, botan_privkey_t rsa_key)

   Set ``p`` to the first RSA prime.

.. cpp:function:: int botan_privkey_rsa_get_q(botan_mp_t q, botan_privkey_t rsa_key)

   Set ``q`` to the second RSA prime.

.. cpp:function:: int botan_privkey_rsa_get_d(botan_mp_t d, botan_privkey_t rsa_key)

   Set ``d`` to the RSA private exponent.

.. cpp:function:: int botan_privkey_rsa_get_n(botan_mp_t n, botan_privkey_t rsa_key)

   Set ``n`` to the RSA modulus.

.. cpp:function:: int botan_privkey_rsa_get_e(botan_mp_t e, botan_privkey_t rsa_key)

   Set ``e`` to the RSA public exponent.

.. cpp:function:: int botan_pubkey_rsa_get_e(botan_mp_t e, botan_pubkey_t rsa_key)

   Set ``e`` to the RSA public exponent.

.. cpp:function:: int botan_pubkey_rsa_get_n(botan_mp_t n, botan_pubkey_t rsa_key)

   Set ``n`` to the RSA modulus.

.. cpp:function:: int botan_privkey_load_rsa(botan_privkey_t* key, \
                                     botan_mp_t p, botan_mp_t q, botan_mp_t e)

   Initialize a private RSA key using parameters p, q, and e.

.. cpp:function:: int botan_pubkey_load_rsa(botan_pubkey_t* key, \
                                    botan_mp_t n, botan_mp_t e)

   Initialize a public RSA key using parameters n and e.

EC specific functions
----------------------------------------

.. cpp:function:: int botan_ec_privkey_get_private_key(botan_privkey_t key, botan_ec_scalar_t* value)

   Get the private value of the EC key.

.. cpp:function:: int botan_ec_privkey_get_group(botan_privkey_t key, botan_ec_group_t* ec_group)

   Get the group of this EC private key.

.. cpp:function:: int botan_ec_pubkey_get_group(botan_pubkey_t key, botan_ec_group_t* ec_group)

   Get the group of this EC public key.

DSA specific functions
----------------------------------------

.. cpp:function:: int botan_privkey_load_dsa(botan_privkey_t* key, \
                                     botan_mp_t p, botan_mp_t q, botan_mp_t g, botan_mp_t x)

   Initialize a private DSA key using group parameters p, q, and g and private key x.

.. cpp:function:: int botan_pubkey_load_dsa(botan_pubkey_t* key, \
                                     botan_mp_t p, botan_mp_t q, botan_mp_t g, botan_mp_t y)

   Initialize a private DSA key using group parameters p, q, and g and public key y.

ElGamal specific functions
----------------------------------------

.. cpp:function:: int botan_privkey_load_elgamal(botan_privkey_t* key, \
                                     botan_mp_t p, botan_mp_t g, botan_mp_t x)

   Initialize a private ElGamal key using group parameters p and g and private key x.

.. cpp:function:: int botan_pubkey_load_elgamal(botan_pubkey_t* key, \
                                     botan_mp_t p, botan_mp_t g, botan_mp_t y)

   Initialize a public ElGamal key using group parameters p and g and public key y.

Diffie-Hellman specific functions
----------------------------------------

.. cpp:function:: int botan_privkey_load_dh(botan_privkey_t* key, \
                                     botan_mp_t p, botan_mp_t g, botan_mp_t x)

   Initialize a private Diffie-Hellman key using group parameters p and g and private key x.

.. cpp:function:: int botan_pubkey_load_dh(botan_pubkey_t* key, \
                                     botan_mp_t p, botan_mp_t g, botan_mp_t y)

   Initialize a public Diffie-Hellman key using group parameters p and g and public key y.

Public Key Encryption/Decryption
----------------------------------------

.. cpp:type:: opaque* botan_pk_op_encrypt_t

   An opaque data type for an encryption operation. Don't mess with it.

.. cpp:function:: int botan_pk_op_encrypt_create(botan_pk_op_encrypt_t* op, \
                                         botan_pubkey_t key, \
                                         const char* padding, \
                                         uint32_t flags)

   Create a new operation object which can be used to encrypt using the provided
   key and the specified padding scheme (such as "OAEP(SHA-256)" for use with
   RSA). Flags should be 0 in this version.

.. cpp:function:: int botan_pk_op_encrypt_destroy(botan_pk_op_encrypt_t op)

   Destroy the object.

.. cpp:function:: int botan_pk_op_encrypt_output_length(botan_pk_op_encrypt_t op, \
                  size_t ptext_len, size_t* ctext_len)

   Returns an upper bound on the output length if a plaintext of length ``ptext_len``
   is encrypted with this key/parameter setting. This allows correctly sizing the
   buffer that is passed to :cpp:func:`botan_pk_op_encrypt`.

.. cpp:function:: int botan_pk_op_encrypt(botan_pk_op_encrypt_t op, \
                                  botan_rng_t rng, \
                                  uint8_t out[], size_t* out_len, \
                                  const uint8_t plaintext[], size_t plaintext_len)

   Encrypt the provided data using the key, placing the output in `out`.  If
   `out` is NULL, writes the length of what the ciphertext would have been to
   `*out_len`. However this is computationally expensive (the encryption
   actually occurs, then the result is discarded), so it is better to use
   :cpp:func:`botan_pk_op_encrypt_output_length` to correctly size the buffer.

.. cpp:type:: opaque* botan_pk_op_decrypt_t

   An opaque data type for a decryption operation. Don't mess with it.

.. cpp:function:: int botan_pk_op_decrypt_create(botan_pk_op_decrypt_t* op, \
                                         botan_privkey_t key, \
                                         const char* padding, \
                                         uint32_t flags)

.. cpp:function:: int botan_pk_op_decrypt_destroy(botan_pk_op_decrypt_t op)

.. cpp:function:: int botan_pk_op_decrypt_output_length(botan_pk_op_decrypt_t op, \
                  size_t ctext_len, size_t* ptext_len)

   For a given ciphertext length, returns the upper bound on the size of the
   plaintext that might be enclosed. This allows properly sizing the output
   buffer passed to :cpp:func:`botan_pk_op_decrypt`.

.. cpp:function:: int botan_pk_op_decrypt(botan_pk_op_decrypt_t op, \
                                  uint8_t out[], size_t* out_len, \
                                  uint8_t ciphertext[], size_t ciphertext_len)

Signature Options
----------------------------------------

.. versionadded:: 3.15.0

.. cpp:type:: opaque* botan_pk_signature_options_t

   An opaque data type holding options for signature generation and
   verification, corresponding to ``Botan::PK_Signature_Options``. Every option
   may be set at most once; setting an option twice or combining mutually
   exclusive options returns ``BOTAN_FFI_ERROR_INVALID_OBJECT_STATE``. Options
   not supported by the chosen key algorithm are rejected when creating the
   sign or verify operation.

.. cpp:function:: int botan_pk_signature_options_init(botan_pk_signature_options_t* opts)

   Create an empty signature options object.

.. cpp:function:: int botan_pk_signature_options_destroy(botan_pk_signature_options_t opts)

   Destroy an object created by :cpp:func:`botan_pk_signature_options_init`.

.. cpp:function:: int botan_pk_signature_options_view_string(botan_pk_signature_options_t opts, \
                                                             botan_view_ctx ctx, \
                                                             botan_view_str_fn view)

   View a human-readable representation of the configured options.

.. cpp:function:: int botan_pk_signature_options_set_hash(botan_pk_signature_options_t opts, \
                                                          const char* hash)

   Specify the hash function to use (e.g. ``"SHA-256"``).

.. cpp:function:: int botan_pk_signature_options_set_padding(botan_pk_signature_options_t opts, \
                                                             const char* padding)

   Specify the padding scheme to use (e.g. ``"PSS"`` or ``"PKCS1v15"``).

.. cpp:function:: int botan_pk_signature_options_set_prehash(botan_pk_signature_options_t opts, \
                                                             const char* prehash)

   Request that the library prehash the message. Pass ``NULL`` to select the
   algorithm-specific default prehash function. Cannot be combined with
   :cpp:func:`botan_pk_signature_options_set_externally_computed_prehash`.

.. cpp:function:: int botan_pk_signature_options_set_externally_computed_prehash( \
   botan_pk_signature_options_t opts, const char* hash)

   Specify that the caller provides an already-hashed digest rather than the
   raw message. Pass ``NULL`` if the hash function is unspecified. Cannot be
   combined with :cpp:func:`botan_pk_signature_options_set_prehash`.

.. cpp:function:: int botan_pk_signature_options_set_context(botan_pk_signature_options_t opts, \
                                                             const uint8_t context[], \
                                                             size_t context_len)

   Specify a binary context string for the signature (for example a FIPS 204
   ML-DSA context up to 255 bytes or an SM2 user identifier). ``context`` may
   be ``NULL`` only when ``context_len`` is ``0``.

.. cpp:function:: int botan_pk_signature_options_set_salt_size(botan_pk_signature_options_t opts, \
                                                               size_t salt_size)

   Specify the salt length in bytes (for example for RSA-PSS).

.. cpp:function:: int botan_pk_signature_options_set_deterministic(botan_pk_signature_options_t opts, \
                                                                   int deterministic)

   Request deterministic signature generation when ``deterministic`` is
   non-zero. Ignored for signature verification.

.. cpp:function:: int botan_pk_signature_options_set_der_encoded(botan_pk_signature_options_t opts, \
                                                                 int der_encoded)

   Request producing or expecting a DER encoded signature (e.g. for ECDSA) when
   ``der_encoded`` is non-zero.

.. cpp:function:: int botan_pk_signature_options_set_explicit_trailer(botan_pk_signature_options_t opts, \
                                                                      int explicit_trailer)

   Request producing or expecting an explicit trailer field (e.g. for ISO-9796)
   when ``explicit_trailer`` is non-zero.

.. cpp:function:: int botan_pk_signature_options_set_provider(botan_pk_signature_options_t opts, \
                                                              const char* provider)

   Specify the provider implementation to use.

Signature Generation
----------------------------------------

.. cpp:type:: opaque* botan_pk_op_sign_t

   An opaque data type for a signature generation operation. Don't mess with it.

.. cpp:function:: int botan_pk_op_sign_create(botan_pk_op_sign_t* op, \
                                      botan_privkey_t key, \
                                      const char* hash_and_padding, \
                                      uint32_t flags)

   Create a signature operator for the provided key. The padding string
   specifies what hash function and padding should be used, for example
   "PKCS1v15(SHA-256)" for PKCS #1 v1.5 padding (used with RSA) or "SHA-384".
   Generally speaking only RSA has special padding modes; for other algorithms
   like ECDSA one just names the hash.

.. cpp:function:: int botan_pk_op_sign_create_with_options(botan_pk_op_sign_t* op, \
                                                           botan_privkey_t key, \
                                                           botan_rng_t rng, \
                                                           botan_pk_signature_options_t opts)

   .. versionadded:: 3.15.0

   Create a signature operator for the provided key using a
   :cpp:type:`botan_pk_signature_options_t` object. ``rng`` must be a valid RNG
   handle and is used for operation setup and internal blinding; the operation
   retains shared ownership of ``rng`` so the caller may destroy its handle
   after this call (see :cpp:func:`botan_is_shared`). ``opts`` may be ``NULL``
   to use default options; it is not consumed and may be reused across multiple
   operations.

.. cpp:function:: int botan_pk_op_sign_destroy(botan_pk_op_sign_t op)

   Destroy an object created by :cpp:func:`botan_pk_op_sign_create` or
   :cpp:func:`botan_pk_op_sign_create_with_options`.

.. cpp:function:: int botan_pk_op_sign_output_length(botan_pk_op_sign_t op, size_t* sig_len)

   Writes the length of the signatures that this signer will produce. This
   allows properly sizing the buffer passed to
   :cpp:func:`botan_pk_op_sign_finish`.

.. cpp:function:: int botan_pk_op_sign_update(botan_pk_op_sign_t op, \
                                      const uint8_t in[], size_t in_len)

   Add bytes of the message to be signed.

.. cpp:function:: int botan_pk_op_sign_finish(botan_pk_op_sign_t op, botan_rng_t rng, \
                                      uint8_t sig[], size_t* sig_len)

   Produce a signature over all of the bytes passed to :cpp:func:`botan_pk_op_sign_update`.
   Afterwards, the sign operator is reset and may be used to sign a new message.

   .. warning::

      For a persistent :ref:`stateful key <stateful_signatures>`, keep the
      private key handle so you can export the updated key after signing.
      Save it durably before releasing the signature. If saving fails,
      discard the signature.

   If ``sig_len`` is smaller than the length returned by
   :cpp:func:`botan_pk_op_sign_output_length`, no signature is created and
   ``BOTAN_FFI_ERROR_INSUFFICIENT_BUFFER_SPACE`` is returned. In this case the
   message is retained, so the call can be repeated with a larger buffer.

Signature Verification
----------------------------------------

.. cpp:type:: opaque* botan_pk_op_verify_t

   An opaque data type for a signature verification operation. Don't mess with it.

.. cpp:function:: int botan_pk_op_verify_create(botan_pk_op_verify_t* op, \
                                        botan_pubkey_t key, \
                                        const char* hash_and_padding, \
                                        uint32_t flags)

.. cpp:function:: int botan_pk_op_verify_create_with_options(botan_pk_op_verify_t* op, \
                                                             botan_pubkey_t key, \
                                                             botan_pk_signature_options_t opts)

   .. versionadded:: 3.15.0

   Create a signature verification operator for the provided key using a
   :cpp:type:`botan_pk_signature_options_t` object. ``opts`` may be ``NULL`` to
   use default options; it is not consumed and may be reused across multiple
   operations.

.. cpp:function:: int botan_pk_op_verify_destroy(botan_pk_op_verify_t op)

.. cpp:function:: int botan_pk_op_verify_update(botan_pk_op_verify_t op, \
                                        const uint8_t in[], size_t in_len)

   Add bytes of the message to be verified

.. cpp:function:: int botan_pk_op_verify_finish(botan_pk_op_verify_t op, \
                                        const uint8_t sig[], size_t sig_len)

   Verify if the signature provided matches with the message provided as calls
   to :cpp:func:`botan_pk_op_verify_update`.

Key Agreement
----------------------------------------

.. cpp:type:: opaque* botan_pk_op_ka_t

   An opaque data type for a key agreement operation. Don't mess with it.

.. cpp:function:: int botan_pk_op_key_agreement_create(botan_pk_op_ka_t* op, \
                                               botan_privkey_t key, \
                                               const char* kdf, \
                                               uint32_t flags)

.. cpp:function:: int botan_pk_op_key_agreement_destroy(botan_pk_op_ka_t op)

.. cpp:function:: int botan_pk_op_key_agreement_export_public(botan_privkey_t key, \
                                                      uint8_t out[], size_t* out_len)

.. cpp:function:: int botan_pk_op_key_agreement_view_public(botan_privkey_t key, \
      botan_view_ctx ctx, botan_view_bin_fn view)

.. cpp:function:: int botan_pk_op_key_agreement(botan_pk_op_ka_t op, \
                                        uint8_t out[], size_t* out_len, \
                                        const uint8_t other_key[], size_t other_key_len, \
                                        const uint8_t salt[], size_t salt_len)

Public Key Encapsulation
----------------------------------------

.. versionadded:: 3.0.0

.. cpp:type:: opaque* botan_pk_op_kem_encrypt_t

   An opaque data type for a KEM operation. Don't mess with it.

.. cpp:function:: int botan_pk_op_kem_encrypt_create(botan_pk_op_kem_encrypt_t* op, \
                         botan_pubkey_t key, const char* kdf)

   Create a KEM operation, encrypt version

.. cpp:function:: int botan_pk_op_kem_encrypt_destroy(botan_pk_op_kem_encrypt_t op)

   Destroy the operation, freeing memory

.. cpp:function:: int botan_pk_op_kem_encrypt_shared_key_length( \
       botan_pk_op_kem_encrypt_t op, \
       size_t desired_shared_key_length, \
       size_t* output_shared_key_length)

   Return the output shared key length, assuming `desired_shared_key_length`
   is provided.

   .. note::

      Normally this will just return `desired_shared_key_length` but may return
      a different value if a "raw" KDF is used (returning the unhashed output),
      or potentially depending on KDF limitations.

.. cpp:function:: int botan_pk_op_kem_encrypt_encapsulated_key_length(botan_pk_op_kem_encrypt_t op, \
        size_t* output_encapsulated_key_length)

   Return the length of the encapsulated key

.. cpp:function:: int botan_pk_op_kem_encrypt_create_shared_key(botan_pk_op_kem_encrypt_t op, \
        botan_rng_t rng, \
        const uint8_t salt[], \
        size_t salt_len, \
        size_t desired_shared_key_len, \
        uint8_t shared_key[], \
        size_t* shared_key_len, \
        uint8_t encapsulated_key[], \
        size_t* encapsulated_key_len)

   Create a new encapsulated key. Use the length query functions beforehand to correctly
   size the output buffers, otherwise an error will be returned.

.. cpp:type:: opaque* botan_pk_op_kem_decrypt_t

   An opaque data type for a KEM operation. Don't mess with it.

.. cpp:function:: int botan_pk_op_kem_decrypt_create(botan_pk_op_kem_decrypt_t* op, \
                         botan_pubkey_t key, const char* kdf)

   Create a KEM operation, decrypt version

.. cpp:function:: int botan_pk_op_kem_decrypt_shared_key_length( \
       botan_pk_op_kem_decrypt_t op, \
       size_t desired_shared_key_length, \
       size_t* output_shared_key_length)

   See :cpp:func:`botan_pk_op_kem_encrypt_shared_key_length`

.. cpp:function:: int botan_pk_op_kem_decrypt_shared_key(botan_pk_op_kem_decrypt_t op, \
        const uint8_t salt[], \
        size_t salt_len, \
        const uint8_t encapsulated_key[], \
        size_t encapsulated_key_len, \
        size_t desired_shared_key_len, \
        uint8_t shared_key[], \
        size_t* shared_key_len)

   Decrypt an encapsulated key and return the shared secret

.. cpp:function:: int botan_pk_op_kem_decrypt_destroy(botan_pk_op_kem_decrypt_t op)

   Destroy the operation, freeing memory


TPM 2.0 Functions
----------------------------------------

.. versionadded:: 3.6.0

.. cpp:type:: opaque* botan_tpm2_ctx_t

   An opaque data type for a TPM 2.0 context object. Don't mess with it.

.. cpp:type:: opaque* botan_tpm2_session_t

   An opaque data type for a TPM 2.0 session object. Don't mess with it.

.. cpp:type:: opaque* botan_tpm2_crypto_backend_state_t

   An opaque data type to hold the TPM 2.0 crypto backend state when registering
   the botan-based crypto backend on a bare ESYS_CONTEXT. When the TPM 2.0
   context is managed via Botan botan_tpm2_ctx_t, this state object is maintained
   internally.

.. cpp:function:: int botan_tpm2_supports_crypto_backend()

   Returns 1 if the Botan-based TPM 2.0 crypto backend is available, 0 otherwise.

.. cpp:function:: int botan_tpm2_ctx_init(botan_tpm2_ctx_t* ctx_out, const char* tcti_nameconf)

   Initialize a TPM 2.0 context object. The TCTI name and configuration are
   mangled into a single string separated by a colon. for instance "device:/dev/tpm0".

.. cpp:function:: int botan_tpm2_ctx_init_ex(botan_tpm2_ctx_t* ctx_out, const char* tcti_name, const char* tcti_conf)

   Initialize a TPM 2.0 context object. The TCTI name and configuration are
   passed as separate strings.

.. cpp:function:: int botan_tpm2_ctx_from_esys(botan_tpm2_ctx_t* ctx_out, ESYS_CONTEXT* esys_ctx)

   Initialize a TPM 2.0 context object from a pre-existing ``ESYS_CONTEXT`` that
   is managed by the application. Destroying this object *will not* finalize the
   ``ESYS_CONTEXT``, this responsibility remains with the application.

.. cpp:function:: int botan_tpm2_ctx_enable_crypto_backend(botan_tpm2_ctx_t ctx, botan_rng_t rng)

   Enable the Botan-based TPM 2.0 crypto backend. Note that the random number
   generator passed to this function must not be dependent on the TPM itself.
   A handle to the passed RNG is kept for the lifetime of the TMP2 context.
   This should be used when the ``ESYS_CONTEXT`` is managed by the TPM 2.0
   wrapper provided by Botan (i.e. the application did not explicitly instantiate
   the ``ESYS_CONTEXT`` itself).

.. cpp:function:: int botan_tpm2_enable_crypto_backend(botan_tpm2_crypto_backend_state_t* cbs_out, \
                                                       ESYS_CONTEXT* esys_ctx, \
                                                       botan_rng_t rng)

   Enable the Botan-based TPM 2.0 crypto backend on a pre-existing ``ESYS_CONTEXT``
   that is managed by the application. Note that the random number generator
   passed to this function must not be dependent on the TPM itself.
   The crypto backend has to keep internal state and retains a handle to the
   passed RNG for the lifetime of it. The application is responsible to keep
   this state alive and destroy it after the ``ESYS_CONTEXT`` is no longer
   used.

.. cpp:function:: int botan_tpm2_unauthenticated_session_init(botan_tpm2_session_t* session_out, botan_tpm2_ctx_t ctx)

   Initialize an unauthenticated session that can be used to encrypt the
   communication between your application and the TPM.

.. cpp:function:: int botan_tpm2_rng_init(botan_rng_t* rng_out, \
                                          botan_tpm2_ctx_t ctx, \
                                          botan_tpm2_session_t s1, \
                                          botan_tpm2_session_t s2, \
                                          botan_tpm2_session_t s3)

   Initialize a random number generator that uses the TPM as a source of entropy.

.. cpp:function:: int botan_tpm2_ctx_destroy(botan_tpm2_ctx_t ctx)

   Destroy a TPM 2.0 context object.

.. cpp:function:: int botan_tpm2_session_destroy(botan_tpm2_session_t session)

   Destroy a TPM 2.0 session object.

.. cpp:function:: int botan_tpm2_crypto_backend_state_destroy(botan_tpm2_crypto_backend_state_t cbs)

   Destroy a TPM 2.0 crypto backend state. This is required when registering the
   botan-based crypto backend on an ESYS_CONTEXT managed by the application
   using botan_tpm2_enable_crypto_backend. When the ESYS_CONTEXT is managed in
   the botan wrapper, and botan_tpm2_ctx_enable_crypto_backend was used, this
   state is managed within the library and does not need to be cleaned up.

X.509 Certificates
----------------------------------------

.. cpp:type:: opaque* botan_x509_cert_t

   An opaque data type for an X.509 certificate. Don't mess with it.

.. cpp:type:: opaque* botan_x509_general_name_t

   An opaque data type for an X.509 GeneralName used to query subject/issuer
   alternative names and name constraints. Don't mess with it.

.. cpp:function:: int botan_x509_cert_load(botan_x509_cert_t* cert_obj, \
                                        const uint8_t cert[], size_t cert_len)

   Load a certificate from the DER or PEM representation

.. cpp:function:: int botan_x509_cert_load_file(botan_x509_cert_t* cert_obj, const char* filename)

   Load a certificate from a file.

.. cpp:function:: int botan_x509_cert_dup(botan_x509_cert_t* cert_obj, botan_x509_cert_t cert)

   Create a new object that refers to the same certificate.

.. cpp:function:: int botan_x509_cert_destroy(botan_x509_cert_t cert)

   Destroy the certificate object

.. cpp:function:: int botan_x509_cert_view_binary_values(botan_x509_cert_t cert, \
                                                         botan_x509_value_type value_type, \
                                                         size_t index, \
                                                         botan_view_ctx ctx, \
                                                         botan_view_bin_fn view_fn)

   Access various binary fields of information contained in the certificate.

   Some of those may be multi-value fields, the `index` parameter may be used
   to enumerate such values until :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE`
   is returned. For singular values, an `index` of 0 must be used.

   See :ref:`x509_getter_function` for further information about the available
   values. If a value does not exist :cpp:enumerator:`BOTAN_FFI_ERROR_NO_VALUE`
   is returned.

.. cpp:function:: int botan_x509_cert_view_binary_values_count(botan_x509_cert_t cert, \
                                                               botan_x509_value_type value_type, \
                                                               size_t* count)

   Get the number of entries for multi-value binary fields of information
   contained in the certificate.

.. cpp:function:: int botan_x509_cert_view_string_values(botan_x509_cert_t cert, \
                                                         botan_x509_value_type value_type, \
                                                         size_t index, \
                                                         botan_view_ctx ctx, \
                                                         botan_view_str_fn view_fn)

   Access various string fields of information contained in the certificate.

   Some of those may be multi-value fields, the `index` parameter may be used
   to enumerate such values until :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE`
   is returned. For singular values, an `index` of 0 must be used.

   See :ref:`x509_getter_function` for further information about the available
   values. If a value does not exist :cpp:enumerator:`BOTAN_FFI_ERROR_NO_VALUE`
   is returned.

.. cpp:function:: int botan_x509_cert_view_string_values_count(botan_x509_cert_t cert, \
                                                               botan_x509_value_type value_type, \
                                                               size_t* count)

   Get the number of entries for multi-value string fields of information
   contained in the certificate.

.. cpp:function:: int botan_x509_cert_get_time_starts(botan_x509_cert_t cert, char out[], size_t* out_len)

   Return the time the certificate becomes valid, as a string in form
   "YYYYMMDDHHMMSSZ" where Z is a literal character reflecting that this time is
   relative to UTC. Prefer :cpp:func:`botan_x509_cert_not_before`.

.. cpp:function:: int botan_x509_cert_get_time_expires(botan_x509_cert_t cert, char out[], size_t* out_len)

   Return the time the certificate expires, as a string in form
   "YYYYMMDDHHMMSSZ" where Z is a literal character reflecting that this time is
   relative to UTC. Prefer :cpp:func:`botan_x509_cert_not_after`.

.. cpp:function:: int botan_x509_cert_not_before(botan_x509_cert_t cert, uint64_t* time_since_epoch)

   Return the time the certificate becomes valid, as seconds since epoch.

.. cpp:function:: int botan_x509_cert_not_after(botan_x509_cert_t cert, uint64_t* time_since_epoch)

   Return the time the certificate expires, as seconds since epoch.

.. cpp:function:: int botan_x509_cert_get_fingerprint(botan_x509_cert_t cert, const char* hash, uint8_t out[], size_t* out_len)

.. cpp:function:: int botan_x509_cert_get_serial_number(botan_x509_cert_t cert, uint8_t out[], size_t* out_len)

   Return the serial number of the certificate as big-endian encoded bytes.

.. cpp:function:: int botan_x509_cert_serial_number(botan_x509_cert_t cert, botan_mp_t* serial_number)

   Return the serial number of the certificate as a multi-precision integer.

.. cpp:function:: int botan_x509_cert_is_ca(botan_x509_cert_t cert)

   Check whether the certificate is marked as a CA certificate.

.. cpp:function:: int botan_x509_cert_get_path_length_constraint(botan_x509_cert_t cert, size_t* path_len)

   Get the path length constraint for a CA certificate.

.. cpp:function:: int botan_x509_cert_get_authority_key_id(botan_x509_cert_t cert, uint8_t out[], size_t* out_len)

   Return the authority key ID set in the certificate, which may be empty.

.. cpp:function:: int botan_x509_cert_get_subject_key_id(botan_x509_cert_t cert, uint8_t out[], size_t* out_len)

   Return the subject key ID set in the certificate, which may be empty.

.. cpp:function:: int botan_x509_cert_get_public_key_bits(botan_x509_cert_t cert, \
                                                  uint8_t out[], size_t* out_len)

   Get the serialized (DER) representation of the public key included in this certificate

.. cpp:function:: int botan_x509_cert_view_public_key_bits(botan_x509_cert_t cert, \
      botan_view_ctx ctx, botan_view_bin_fn view)

   View the serialized (DER) representation of the public key included in this certificate

.. cpp:function:: int botan_x509_cert_get_public_key(botan_x509_cert_t cert, botan_pubkey_t* key)

   Get the public key included in this certificate as a newly allocated object

.. cpp:function:: int botan_x509_cert_get_issuer_dn(botan_x509_cert_t cert, \
                                            const char* key, size_t index, \
                                            uint8_t out[], size_t* out_len)

   Get a value from the issuer DN field. If the index is out of range,
   :cpp:enumerator:`BOTAN_FFI_ERROR_BAD_PARAMETER` is returned for historical
   reasons.

.. cpp:function:: int botan_x509_cert_get_issuer_dn_count(botan_x509_cert_t cert, \
                                                          const char* key, size_t* count)

   Get the number of values for a given key in the issuer DN field.

.. cpp:function:: int botan_x509_cert_get_subject_dn(botan_x509_cert_t cert, \
                                             const char* key, size_t index, \
                                             uint8_t out[], size_t* out_len)

   Get a value from the subject DN field. If the index is out of range,
   :cpp:enumerator:`BOTAN_FFI_ERROR_BAD_PARAMETER` is returned for historical
   reasons.

.. cpp:function:: int botan_x509_cert_get_subject_dn_count(botan_x509_cert_t cert, \
                                                           const char* key, size_t* count)

   Get the number of values for a given key in the subject DN field.

.. cpp:function:: int botan_x509_cert_to_string(botan_x509_cert_t cert, char out[], size_t* out_len)

   Format the certificate as a free-form string.

.. cpp:function:: int botan_x509_cert_view_as_string(botan_x509_cert_t cert, \
      botan_view_ctx ctx, botan_view_str_fn view)

   View the certificate as a free-form string.

.. cpp:enum:: botan_x509_cert_key_constraints

   Certificate key usage constraints. Allowed values: `NO_CONSTRAINTS`,
   `DIGITAL_SIGNATURE`, `NON_REPUDIATION`, `KEY_ENCIPHERMENT`,
   `DATA_ENCIPHERMENT`, `KEY_AGREEMENT`, `KEY_CERT_SIGN`,
   `CRL_SIGN`, `ENCIPHER_ONLY`, `DECIPHER_ONLY`.

.. cpp:function:: int botan_x509_cert_allowed_usage(botan_x509_cert_t cert, unsigned int key_usage)

.. cpp:function:: int botan_x509_cert_allowed_extended_usage_str(botan_x509_cert_t cert, const char* oid)

   Check whether the certificate has the specified extended key usage OID from
   `RFC 5280 - 4.2.1.12 <https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12>`_.
   If the certificate has no extended key usage extension, this will always
   behave as if the requested OID is *not present*.

.. cpp:function:: int botan_x509_cert_allowed_extended_usage_oid(botan_x509_cert_t cert, botan_asn1_oid_t oid)

   Check whether the certificate has the specified extended key usage OID from
   `RFC 5280 - 4.2.1.12 <https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12>`_.
   If the certificate has no extended key usage extension, this will always
   behave as if the requested OID is *not present*.

.. cpp:enum:: botan_x509_general_name_types

   GeneralName data types. Allowed values:
   `BOTAN_X509_OTHER_NAME`, `BOTAN_X509_EMAIL_ADDRESS`, `BOTAN_X509_DNS_NAME`,
   `BOTAN_X509_DIRECTORY_NAME`, `BOTAN_X509_URI`, `BOTAN_X509_IP_ADDRESS`.

.. cpp:function:: int botan_x509_general_name_get_type(botan_x509_general_name_t name, unsigned int* type)

   Get the data type of the GeneralName object as a member of
   :cpp:enum:`botan_x509_general_name_types`. Depending on this type, one of the
   view functions below can be used to extract the value.

   `BOTAN_X509_DIRECTORY_NAME` is a binary DER encoding of a distinguished name.
   `BOTAN_X509_IP_ADDRESS` is a big endian binary encoding of the IP address
   optionally concatenated with the subnet mask.
   `BOTAN_X509_EMAIL_ADDRESS`, `BOTAN_X509_DNS_NAME`, and `BOTAN_X509_URI` are
   characters arrays.
   Support for `BOTAN_X509_OTHER_NAME` is deprecated and cannot be viewed using
   these functions.

.. cpp:function:: int botan_x509_general_name_view_string_value(botan_x509_general_name_t name, \
                                                                botan_view_ctx ctx, \
                                                                botan_view_str_fn view)

   Allows querying the value of GeneralName objects of type
   `BOTAN_X509_EMAIL_ADDRESS`, `BOTAN_X509_DNS_NAME`, `BOTAN_X509_URI`, and
   `BOTAN_X509_IP_ADDRESS`.

.. cpp:function:: int botan_x509_general_name_view_binary_value(botan_x509_general_name_t name, \
                                                                botan_view_ctx ctx, \
                                                                botan_view_bin_fn view)

   Allows querying the value of GeneralName objects of type
   `BOTAN_X509_DIRECTORY_NAME` (as DER encoded distinguished name) and
   `BOTAN_X509_IP_ADDRESS` (as big-endian encoded IP address + subnet mask).

.. cpp:function:: int botan_x509_general_name_destroy(botan_x509_general_name_t alt_names)

   Destroy the GeneralName object.

.. cpp:function:: int botan_x509_cert_permitted_name_constraints(botan_x509_cert_t cert, \
                                                                 size_t index, \
                                                                 botan_x509_general_name_t* constraint)

   Enumerate the permitted name constraints in the certificate as GeneralName
   objects. If the given index is not available,
   :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE` is returned.

.. cpp:function:: int botan_x509_cert_permitted_name_constraints_count(botan_x509_cert_t cert, \
                                                                       size_t* count)

   Get the number of permitted name constraints in the certificate.

.. cpp:function:: int botan_x509_cert_excluded_name_constraints(botan_x509_cert_t cert, \
                                                                size_t index, \
                                                                botan_x509_general_name_t* constraint)

   Enumerate the excluded name constraints in the certificate as GeneralName
   objects. If the given index is not available,
   :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE` is returned.

.. cpp:function:: int botan_x509_cert_excluded_name_constraints_count(botan_x509_cert_t cert, \
                                                                       size_t* count)

   Get the number of excluded name constraints in the certificate.

.. cpp:function:: int botan_x509_cert_subject_alternative_names(botan_x509_cert_t cert, \
                                                                size_t index, \
                                                                botan_x509_general_name_t* alt_name)

   Enumerate the subject alternative names in the certificate as GeneralName
   objects. If the given index is not available,
   :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE` is returned.

.. cpp:function:: int botan_x509_cert_subject_alternative_names_count(botan_x509_cert_t cert, \
                                                                      size_t* count)

   Get the number of subject alternative names in the certificate.

.. cpp:function:: int botan_x509_cert_issuer_alternative_names(botan_x509_cert_t cert, \
                                                               size_t index, \
                                                               botan_x509_general_name_t* alt_name)

   Enumerate the issuer alternative names in the certificate as GeneralName
   objects. If the given index is not available,
   :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE` is returned.

.. cpp:function:: int botan_x509_cert_issuer_alternative_names_count(botan_x509_cert_t cert, \
                                                                      size_t* count)

   Get the number of issuer alternative names in the certificate.

.. cpp:function:: int botan_x509_cert_verify(int* validation_result, \
                  botan_x509_cert_t cert, \
                  const botan_x509_cert_t* intermediates, \
                  size_t intermediates_len, \
                  const botan_x509_cert_t* trusted, \
                  size_t trusted_len, \
                  const char* trusted_path, \
                  size_t required_strength, \
                  const char* hostname, \
                  uint64_t reference_time)

    Verify a certificate. Returns 0 if validation was successful, 1 if
    unsuccessful, or negative on error.

    Sets ``validation_result`` to a code that provides more information.

    If not needed, set ``intermediates`` to NULL and ``intermediates_len`` to
    zero.

    If not needed, set ``trusted`` to NULL and ``trusted_len`` to zero.

    The ``trusted_path`` refers to a directory where one or more trusted CA
    certificates are stored. It may be NULL if not needed.

    Set ``required_strength`` to indicate the minimum key and hash strength
    that is allowed. For instance setting to 80 allows 1024-bit RSA and SHA-1.
    Setting to 110 requires 2048-bit RSA and SHA-256 or higher. Set to zero
    to accept a default.

    Set ``reference_time`` to be the time which the certificate chain is
    validated against. Use zero to use the current system clock.

.. cpp:function:: int botan_x509_cert_verify_with_crl(int* validation_result, \
                  botan_x509_cert_t cert, \
                  const botan_x509_cert_t* intermediates, \
                  size_t intermediates_len, \
                  const botan_x509_cert_t* trusted, \
                  size_t trusted_len, \
                  const botan_x509_crl_t* crls, \
                  size_t crls_len, \
                  const char* trusted_path, \
                  size_t required_strength, \
                  const char* hostname, \
                  uint64_t reference_time)

   Certificate path validation supporting Certificate Revocation Lists.

   Works the same as ``botan_x509_cert_verify``.

   ``crls`` is an array of ``botan_x509_crl_t`` objects, ``crls_len`` is its length.

.. cpp:function:: const char* botan_x509_cert_validation_status(int code)

   Return a (statically allocated) string associated with the verification
   result, or NULL if the code is not known.

.. cpp:function:: int botan_x509_ext_ip_addr_blocks_get_counts(botan_x509_cert_t cert, \
                  size_t* v4_count, \
                  size_t* v6_count)

   Get info about the IP Address Blocks extension from `RFC 3779 <https://www.rfc-editor.org/rfc/rfc3779>`_.
   ``v4_count`` is set to the number of v4 families contained in the extension,
   ``v6_count`` to the number of v6 families. If the extension is not present, :cpp:enumerator:`BOTAN_FFI_ERROR_NO_VALUE` is returned.

   If the extension is not present or an error occurs, ``v4_count`` and ``v6_count`` are not modified.

.. cpp:function:: int botan_x509_ext_ip_addr_blocks_get_family(botan_x509_cert_t cert, \
                  int ipv6, \
                  size_t i, \
                  int* has_safi, \
                  uint8_t* safi, \
                  int* present, \
                  size_t* count)

   Get info about a specific family in the extension.
   ``ipv6`` should be set to 0 for v4 families, 1 for v6 families.
   ``i`` is the local index for each family type, the first v4 family is at (``i = 0``, ``ipv6 = 0``), the first v6 family is at (``i = 0``, ``ipv6 = 1``).
   The number of v4 / v6 families corresponds to the ``v4_count`` / ``v6_count`` values obtained from :cpp:func:`botan_x509_ext_ip_addr_blocks_get_counts`.
   ``has_safi`` is set to 1 if the family has an associated SAFI, else 0.
   ``safi`` contains the SAFI if the family has one, otherwise its value is not modified.
   ``present`` is set to 1 if the family has range values, 0 if it is marked as "inherit".
   ``count`` is set to the number of ranges contained if any, otherwise its value is not modified.

   The output parameters ``has_safi``, ``safi``, ``present`` and ``count`` may be modified even if the extension is not present or some other error occurs.
   In this event, the value of each output parameter after the call returns is undefined.

.. cpp:function:: int botan_x509_ext_ip_addr_blocks_get_address(botan_x509_cert_t cert, \
                  int ipv6, \
                  size_t i, \
                  size_t entry, \
                  uint8_t min_out[], \
                  uint8_t max_out[], \
                  size_t* out_len)

   Get info about a specific range in the extension.
   ``ipv6`` and ``i`` behave as in :cpp:func:`botan_x509_ext_ip_addr_blocks_get_family`.
   ``entry`` is the index to the range in the family, between 0 and (not including) ``count``.
   ``min_out`` and ``max_out`` are set to the min and max addresses of the range respectively.
   ``out_len`` should be set to 4 for v4 families, 16 for v6 families, the two arrays must also be that size.

   The output parameters ``min_out``, ``max_out`` and ``out_len`` may be modified even if the extension is not present or some other error occurs.
   In this event, the value of each output parameter after the call returns is undefined.

.. cpp:function:: int botan_x509_ext_as_blocks_get_info(botan_x509_cert_t cert, \
                  int asnum, \
                  int* present, \
                  size_t* count)

   Get info about the AS Blocks extension from `RFC 3779 <https://www.rfc-editor.org/rfc/rfc3779>`_.
   ``asnum`` should be set to 1 to get info about the ASNUM part of the extension, 0 for RDI.
   ``present`` is set to 1 if a value is contained, 0 if that part of the extension is marked as "inherit".
   If the part is not present at all, :cpp:enumerator:`BOTAN_FFI_ERROR_NO_VALUE` will be returned.
   ``count`` is set to the number of entries for that part if any, otherwise its value is not modified.

   If the extension is not present or an error occurs, ``present`` and ``count`` are not modified.

.. cpp:function:: int botan_x509_ext_as_blocks_get_entry_at(botan_x509_cert_t cert, \
                  int asnum, \
                  size_t i, \
                  uint32_t* min, \
                  uint32_t* max)

   Get info about a specific entry from the extension.
   ``asnum`` behaves as in :cpp:func:`botan_x509_ext_as_blocks_get_info`, ``i`` is the index for that part,
   between 0 and (not including) ``count``.
   ``min`` and ``max`` will be set to the minimum and maximum AS numbers of the range respectively.

   If the extension is not present or an error occurs, ``min`` and ``max`` are not modified.

X.509 Certificate Revocation Lists
----------------------------------------

.. cpp:type:: opaque* botan_x509_crl_t

   An opaque data type for an X.509 CRL.

.. cpp:type:: opaque* botan_x509_crl_entry_t

   An opaque data type for an X.509 CRL entry.

.. cpp:function:: int botan_x509_crl_load(botan_x509_crl_t* crl_obj, \
                                        const uint8_t crl[], size_t crl_len)

   Load a CRL from the DER or PEM representation.

.. cpp:function:: int botan_x509_crl_load_file(botan_x509_crl_t* crl_obj, const char* filename)

   Load a CRL from a file.

.. cpp:function:: int botan_x509_crl_create(botan_x509_crl_t* crl_obj, \
                  botan_rng_t rng, \
                  botan_x509_cert_t ca_cert, \
                  botan_privkey_t ca_key, \
                  uint64_t issue_time, \
                  uint32_t next_update, \
                  const char* hash_fn, \
                  const char* padding)

   Create a new CRL. ``issue_time`` is expected to be a UNIX timestamp, in seconds.
   ``next_update`` is the number of seconds after ``issue_time`` until the CRL expires.
   ``hash_fn`` and ``padding`` may be NULL.

.. cpp:enum:: botan_x509_crl_reason_code

   CRL revocation reason codes. Allowed values: `BOTAN_CRL_ENTRY_UNSPECIFIED`,
   `BOTAN_CRL_ENTRY_KEY_COMPROMISE`, `BOTAN_CRL_ENTRY_CA_COMPROMISE`, `BOTAN_CRL_ENTRY_AFFILIATION_CHANGED`,
   `BOTAN_CRL_ENTRY_SUPERSEDED`, `BOTAN_CRL_ENTRY_CESSATION_OF_OPERATION`, `BOTAN_CRL_ENTRY_CERTIFICATE_HOLD`,
   `BOTAN_CRL_ENTRY_REMOVE_FROM_CRL`, `BOTAN_CRL_ENTRY_PRIVILEGE_WITHDRAWN`, `BOTAN_CRL_ENTRY_AA_COMPROMISE`.

.. cpp:function:: int botan_x509_crl_entry_create(botan_x509_crl_entry_t* entry, botan_x509_cert_t cert, int reason_code)

   Create a new CRL entry to be added to a CRL later.

.. cpp:function:: int botan_x509_crl_update(botan_x509_crl_t* crl_obj, \
                  botan_x509_crl_t last_crl, \
                  botan_rng_t rng, \
                  botan_x509_cert_t ca_cert, \
                  botan_privkey_t ca_key, \
                  uint64_t issue_time, \
                  uint32_t next_update, \
                  const botan_x509_crl_entry_t* new_entries, \
                  size_t new_entries_len, \
                  const char* hash_fn, \
                  const char* padding)

   Revoke some certificates. This does not update the given CRL in place.
   ``issue_time`` is expected to be a UNIX timestamp, in seconds.
   ``next_update`` is the number of seconds after ``issue_time`` until the CRL expires.
   ``hash_fn`` and ``padding`` may be NULL.
   ``new_entries`` is an array of ``botan_x509_crl_entry_t`` objects, ``new_entries_len`` is its length.

.. cpp:function:: int botan_x509_crl_verify_signature(botan_x509_crl_t crl, botan_pubkey_t key)

   Verify the signature of a CRL. Returns 1 if the signature is valid, 0 otherwise.

.. cpp:function:: int botan_x509_crl_destroy(botan_x509_crl_t crl)

   Destroy the CRL object.

.. cpp:function:: int botan_x509_crl_this_update(botan_x509_crl_t crl, uint64_t* time_since_epoch)

   Return the time the CRL becomes valid, as seconds since epoch.

.. cpp:function:: int botan_x509_crl_next_update(botan_x509_crl_t crl, uint64_t* time_since_epoch)

   Return the time the CRL expires, as seconds since epoch. Note that this field
   is technically optional in CRLs, if the CRL does not specify a "next update"
   timestamp, :cpp:enumerator:`BOTAN_FFI_ERROR_NO_VALUE` is returned.

.. cpp:function:: int botan_x509_crl_view_binary_values(botan_x509_crl_t crl, \
                                                        botan_x509_value_type value_type, \
                                                        size_t index, \
                                                        botan_view_ctx ctx, \
                                                        botan_view_bin_fn view_fn)

   Access various binary fields of information contained in the CRL.

   Some of those may be multi-value fields, the `index` parameter may be used
   to enumerate such values until :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE`
   is returned. For singular values, an `index` of 0 must be used.

   See :ref:`x509_getter_function` for further information about the available
   values. If a value does not exist :cpp:enumerator:`BOTAN_FFI_ERROR_NO_VALUE`
   is returned.

.. cpp:function:: int botan_x509_crl_view_binary_values_count(botan_x509_crl_t crl, \
                                                               botan_x509_value_type value_type, \
                                                               size_t* count)

   Get the number of entries for multi-value binary fields of information
   contained in the CRL.

.. cpp:function:: int botan_x509_crl_view_string_values(botan_x509_crl_t crl, \
                                                        botan_x509_value_type value_type, \
                                                        size_t index, \
                                                        botan_view_ctx ctx, \
                                                        botan_view_str_fn view_fn)

   Access various string fields of information contained in the CRL.

   Some of those may be multi-value fields, the `index` parameter may be used
   to enumerate such values until :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE`
   is returned. For singular values, an `index` of 0 must be used.

   See :ref:`x509_getter_function` for further information about the available
   values. If a value does not exist :cpp:enumerator:`BOTAN_FFI_ERROR_NO_VALUE`
   is returned.

.. cpp:function:: int botan_x509_crl_view_string_values_count(botan_x509_crl_t crl, \
                                                               botan_x509_value_type value_type, \
                                                               size_t* count)

   Get the number of entries for multi-value string fields of information
   contained in the CRL.

.. cpp:function:: int botan_x509_crl_view_issuer_dn(botan_x509_crl_t crl, \
                                                   const char* key, size_t index, \
                                                   botan_view_ctx ctx, \
                                                   botan_view_str_fn view_fn)

   Get a value from the issuer DN field. If the index is out of range,
   :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE` is returned.

.. cpp:function:: int botan_x509_crl_view_issuer_dn_count(botan_x509_crl_t crl, \
                                                          const char* key, size_t* count)

   Get the number of values for a given key in the issuer DN field.

.. cpp:function:: int botan_x509_is_revoked(botan_x509_crl_t crl, botan_x509_cert_t cert)

   Check whether a given ``crl`` contains a given ``cert``.
   Return ``0`` when the certificate is revoked, ``-1`` otherwise.

.. cpp:function:: int botan_x509_crl_entries(botan_x509_crl_t crl, \
                                             size_t index, \
                                             botan_x509_crl_entry_t *entry)

   List the entries in the CRL. Using the `index` parameter applications can
   enumerate all entries in the CRL. If the list of entries is exhausted, this
   will return :cpp:enumerator:`BOTAN_FFI_ERROR_OUT_OF_RANGE`.

.. cpp:function:: int botan_x509_crl_entries_count(botan_x509_crl_t crl, size_t* count)

   Get the number of entries in the CRL.

.. cpp:function:: int botan_x509_crl_entry_reason(botan_x509_crl_entry_t entry, int* reason_code)

   Get the revocation reason code for the given CRL entry. The reason code is
   according to `RFC 5280 - 5.3.1 <https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1>`, see :cpp:enum:`botan_x509_crl_reason_code`.

.. cpp:function:: int botan_x509_crl_entry_revocation_date(botan_x509_crl_entry_t entry, uint64_t* time_since_epoch)

   Get the revocation date for the given CRL entry, as seconds since epoch.

.. cpp:function:: int botan_x509_crl_entry_serial_number(botan_x509_crl_entry_t entry, botan_mp_t* serial_number)

   Get the serial number for the given CRL entry as a multi-precision integer.

.. cpp:function:: int botan_x509_crl_entry_view_serial_number(botan_x509_crl_entry_t entry, botan_view_ctx ctx, botan_view_bin_fn view)

   View the serial number for the given CRL entry, as big-endian encoded bytes.

.. cpp:function:: int botan_x509_crl_entry_destroy(botan_x509_crl_entry_t entry)

   Destroy the CRL entry object.

.. _x509_getter_function:

X.509 Available Generic Getter Values
----------------------------------------

Most X.509 objects may contain various data fields that may be of interest for
using applications. Many of those values can be queried through a generic API
that is extensible without introducing ABI incompatibilities.

All available value types of the generic X.509 object getters are:

.. cpp:enumerator:: BOTAN_X509_SERIAL_NUMBER

   The binary big-endian encoded serial number of a certificate or CRL.

.. cpp:enumerator:: BOTAN_X509_SUBJECT_DN_BITS

   The DER encoded subject distinguished name of the certificate.

.. cpp:enumerator:: BOTAN_X509_ISSUER_DN_BITS

   The DER encoded issuer distinguished name of a certificate or CRL.

.. cpp:enumerator:: BOTAN_X509_SUBJECT_KEY_IDENTIFIER

   The subject key identifier (usually a hash of the certificate's public key)
   in binary format.

.. cpp:enumerator:: BOTAN_X509_AUTHORITY_KEY_IDENTIFIER

   The issuer's key identifier (usually a hash of the issuer's public key) in
   binary format.

.. cpp:enumerator:: BOTAN_X509_PUBLIC_KEY_PKCS8_BITS

   The certificate's public key in PKCS#8 format (DER encoding).

.. cpp:enumerator:: BOTAN_X509_TBS_DATA_BITS

   The "To-Be-Signed" data of a certificate or CRL (DER encoding).

.. cpp:enumerator:: BOTAN_X509_SIGNATURE_SCHEME_BITS

   The signature scheme descriptor of a certificate or CRL (DER encoding).

.. cpp:enumerator:: BOTAN_X509_SIGNATURE_BITS

   The raw signature data of a certificate or CRL. The encoding depends on the
   signature algorithm but is always in binary format.

.. cpp:enumerator:: BOTAN_X509_DER_ENCODING

   The binary DER encoding of the entire certificate or CRL object.

.. cpp:enumerator:: BOTAN_X509_PEM_ENCODING

   The string-based PEM encoding of the entire certificate or CRL object.

.. cpp:enumerator:: BOTAN_X509_CRL_DISTRIBUTION_URLS

   The CRL distribution points (URLs) noted in the certificate as a character
   array. There might be more than one such URL defined in a certificate.

.. cpp:enumerator:: BOTAN_X509_OCSP_RESPONDER_URLS

   The OCSP responders (URLs) noted in the certificate as a character array.
   There might be more than one such URL defined in a certificate.

.. cpp:enumerator:: BOTAN_X509_CA_ISSUERS_URLS

   The URLs of the issuing CA certificate of a certificate as a character array.
   There might be more than one such URL defined in a certificate.

SPAKE2+ Password Authenticated Key Exchange
--------------------------------------------

.. versionadded:: 3.13.0

An implementation of the SPAKE2+ password authenticated key exchange
(RFC 9383). The *prover* knows the password itself, while the *verifier*
stores only a registration record derived from the password. See
:doc:`spake2p` for a description of the protocol and the expected
message flow.

The identity, salt, and context parameters of these functions may be null,
if the corresponding length is zero. Since the lengths of the outputs vary
with the system parameters, all outputs are produced using view callbacks.

.. cpp:type:: opaque* botan_spake2p_params_t

   An opaque data type for SPAKE2+ system parameters, which select the
   elliptic curve group, the SPAKE2+ M/N group elements, and the hash
   function. Objects created from the system parameters hold their own
   copy, so the parameters may be destroyed at any time.

.. cpp:function:: int botan_spake2p_params_init(botan_spake2p_params_t* params, const char* ciphersuite)

   Create system parameters from an RFC 9383 ciphersuite name, one of
   "P256-SHA256", "P256-SHA512", "P384-SHA256", "P384-SHA512", or
   "P521-SHA512", all using HMAC key confirmation.

.. cpp:function:: int botan_spake2p_params_init_custom(botan_spake2p_params_t* params, \
                  botan_ec_group_t group, const uint8_t seed[], size_t seed_len, \
                  const char* hash_fn)

   Create custom system parameters for an arbitrary group, deriving the
   M/N group elements from the seed using hash to curve; returns
   ``BOTAN_FFI_ERROR_NOT_IMPLEMENTED`` if the group does not support hash
   to curve. Both peers must use the same group, seed, and hash.

.. cpp:function:: int botan_spake2p_params_destroy(botan_spake2p_params_t params)

   Destroy an object.

.. cpp:function:: int botan_spake2p_params_share_size(botan_spake2p_params_t params, size_t* share_size)

   Return the size in bytes of a key share (shareP or shareV).

.. cpp:function:: int botan_spake2p_params_confirmation_size(botan_spake2p_params_t params, size_t* confirmation_size)

   Return the size in bytes of a key confirmation message (confirmP or confirmV).

.. cpp:function:: int botan_spake2p_derive_secret(botan_spake2p_params_t params, \
                  const char* password, \
                  const uint8_t prover_id[], size_t prover_id_len, \
                  const uint8_t verifier_id[], size_t verifier_id_len, \
                  const uint8_t salt[], size_t salt_len, \
                  botan_view_ctx ctx, botan_view_bin_fn view)

   Derive a prover secret (w0 and w1) from a password, using Argon2id.
   The view callback is invoked with the serialized prover secret, which
   is password equivalent and must be protected accordingly. It is used
   with ``botan_spake2p_registration_record`` and
   ``botan_spake2p_prover_init``.

.. cpp:function:: int botan_spake2p_registration_record(botan_spake2p_params_t params, \
                  botan_rng_t rng, const uint8_t secret[], size_t secret_len, \
                  botan_view_ctx ctx, botan_view_bin_fn view)

   Compute a registration record (w0 and L) from a serialized prover
   secret. The record is provided to the verifier during registration.
   While it does not allow directly impersonating the prover, it does
   allow offline password guessing attacks, so it should be protected.

.. cpp:type:: opaque* botan_spake2p_prover_t

   An opaque data type for a SPAKE2+ prover.

.. cpp:function:: int botan_spake2p_prover_init(botan_spake2p_prover_t* prover, \
                  botan_spake2p_params_t params, \
                  const uint8_t secret[], size_t secret_len, \
                  const uint8_t prover_id[], size_t prover_id_len, \
                  const uint8_t verifier_id[], size_t verifier_id_len, \
                  const uint8_t context[], size_t context_len)

   Initialize a prover from a serialized prover secret. The identities
   and context must be agreed upon by both parties; the identities must
   additionally match the values used when deriving the prover secret.

.. cpp:function:: int botan_spake2p_prover_destroy(botan_spake2p_prover_t prover)

   Destroy an object.

.. cpp:function:: int botan_spake2p_prover_generate_message(botan_spake2p_prover_t prover, \
                  botan_rng_t rng, botan_view_ctx ctx, botan_view_bin_fn view)

   Generate the prover's key share (shareP), which is sent to the
   verifier. This can be called only once per prover object.

.. cpp:function:: int botan_spake2p_prover_process_message(botan_spake2p_prover_t prover, \
                  botan_rng_t rng, const uint8_t peer_message[], size_t peer_message_len, \
                  botan_view_ctx ctx, botan_view_bin_fn view)

   Consume the verifier's response (shareV followed by confirmV) and
   produce the prover's key confirmation (confirmP), which is sent to the
   verifier. Returns ``BOTAN_FFI_ERROR_BAD_MAC`` if the verifier's key
   confirmation is wrong, typically meaning the passwords do not match.

.. cpp:function:: int botan_spake2p_prover_shared_secret(botan_spake2p_prover_t prover, \
                  botan_view_ctx ctx, botan_view_bin_fn view)

   Return the shared secret (K_shared). This may be called only after
   ``botan_spake2p_prover_process_message`` has succeeded.

.. cpp:type:: opaque* botan_spake2p_verifier_t

   An opaque data type for a SPAKE2+ verifier.

.. cpp:function:: int botan_spake2p_verifier_init(botan_spake2p_verifier_t* verifier, \
                  botan_spake2p_params_t params, \
                  const uint8_t record[], size_t record_len, \
                  const uint8_t prover_id[], size_t prover_id_len, \
                  const uint8_t verifier_id[], size_t verifier_id_len, \
                  const uint8_t context[], size_t context_len)

   Initialize a verifier from a serialized registration record. See
   ``botan_spake2p_prover_init`` for the requirements on the identities
   and context.

.. cpp:function:: int botan_spake2p_verifier_destroy(botan_spake2p_verifier_t verifier)

   Destroy an object.

.. cpp:function:: int botan_spake2p_verifier_process_message(botan_spake2p_verifier_t verifier, \
                  botan_rng_t rng, const uint8_t peer_message[], size_t peer_message_len, \
                  botan_view_ctx ctx, botan_view_bin_fn view)

   Consume the prover's key share (shareP) and produce the verifier's
   response (shareV followed by confirmV), which is sent to the prover.
   This can be called only once per verifier object.

.. cpp:function:: int botan_spake2p_verifier_verify_confirmation(botan_spake2p_verifier_t verifier, \
                  const uint8_t confirmation[], size_t confirmation_len)

   Check the prover's key confirmation (confirmP). Returns
   ``BOTAN_FFI_ERROR_BAD_MAC`` if the confirmation is wrong, meaning the
   prover does not know the password.

.. cpp:function:: int botan_spake2p_verifier_skip_confirmation(botan_spake2p_verifier_t verifier)

   Can be called after ``botan_spake2p_verifier_process_message``, in
   place of ``botan_spake2p_verifier_verify_confirmation``, to allow
   extracting the shared secret without having checked the prover's key
   confirmation.

   .. warning::

      After calling this, nothing is known about the peer; only a prover
      which knows the password can compute the same shared secret, but no
      evidence of this has been received. It is intended solely for
      protocols which embed SPAKE2+ and perform the prover's key
      confirmation themselves, such as the proposed PAKE extension for
      TLS 1.3, where the TLS handshake takes the place of confirmP.
      Anywhere else, use ``botan_spake2p_verifier_verify_confirmation``.

.. cpp:function:: int botan_spake2p_verifier_shared_secret(botan_spake2p_verifier_t verifier, \
                  botan_view_ctx ctx, botan_view_bin_fn view)

   Return the shared secret (K_shared). This may be called only after
   ``botan_spake2p_verifier_verify_confirmation`` has succeeded, or after
   ``botan_spake2p_verifier_skip_confirmation``.

ZFEC (Forward Error Correction)
----------------------------------------

.. versionadded:: 3.0.0

.. cpp:function:: int botan_zfec_encode(size_t K, size_t N, \
                  const uint8_t *input, size_t size, uint8_t **outputs)

  Perform forward error correction encoding. The input length must be a multiple
  of `K` bytes. The `outputs` parameter must point to `N` output buffers,
  each of length `size / K`.

  Any `K` of the `N` output shares is sufficient to recover the original input.

.. cpp:function:: int botan_zfec_decode(size_t K, size_t N, const size_t *indexes, \
                  uint8_t *const*const inputs, size_t shareSize, uint8_t **outputs)

  Decode some FEC shares. The indexes and inputs must be exactly K in length.
  The `indexes` array specifies which shares are presented in `inputs`.
  Each input must be of length `shareSize`. The output is written to the
  `K` buffers in `outputs`, each buffer must be `shareSize` long.

TLS (Experimental)
----------------------------------------

.. versionadded:: 3.14.0

.. warning::

   The TLS C API is experimental. It is provided by the module ``ffi_tls``,
   which is not part of a default build; configure with
   ``--enable-modules=ffi_tls`` or ``--enable-experimental-features`` to
   build it. Its functions may change incompatibly in a future release until
   the module is marked stable.

The TLS functions are declared in a separate header ``botan/ffi_tls.h``, which
includes ``botan/ffi.h``. C code can detect the module at compile time by
testing ``BOTAN_HAS_FFI_TLS`` from ``botan/build.h``. Two functions declared in
``botan/ffi.h`` are always available and allow detecting it at runtime:

.. cpp:function:: uint32_t botan_ffi_tls_api_version()

   Returns the version of the TLS FFI API provided by the library, in the form
   YYYYMMDD, or 0 if the library was built without the ``ffi_tls`` module. The
   same value is available at compile time as ``BOTAN_FFI_TLS_API_VERSION`` in
   ``botan/ffi_tls.h``.

.. cpp:function:: int botan_ffi_tls_supports_api(uint32_t version)

   Returns 0 iff the TLS FFI API version specified is supported by this
   library, otherwise -1 (also whenever the ``ffi_tls`` module is not built).

TLS Policies
^^^^^^^^^^^^^

.. cpp:type:: opaque* botan_tls_policy_t

   An opaque data type for a TLS policy (``Botan::TLS::Policy``), which
   controls which protocol versions, ciphersuites and parameters a TLS channel
   accepts. A policy is immutable after creation and may be shared between
   several channels. Don't mess with it.

.. cpp:function:: int botan_tls_policy_init(botan_tls_policy_t* policy, const char* name)

   Create one of the library's stock policies. Valid names are ``"default"``
   (``Botan::TLS::Policy``), ``"strict"`` (``Strict_Policy``) and
   ``"bsi_tr_02102_2"`` (``BSI_TR_02102_2``); a NULL name selects the default
   policy. Returns ``BOTAN_FFI_ERROR_BAD_PARAMETER`` for an unknown name.

.. cpp:function:: int botan_tls_policy_init_from_text(botan_tls_policy_t* policy, const char* text)

   Create a policy from text in the format of ``Botan::TLS::Text_Policy``: one
   ``key = value`` setting per line, ``#`` starts a comment, and any key that
   is not mentioned keeps the value of the default policy. See
   :ref:`api_ref/tls:TLS Policies` for the available keys.

   A line that is not of the form ``key = value`` is rejected with
   ``BOTAN_FFI_ERROR_INVALID_INPUT``. Values are checked only when the policy
   is consulted, so an invalid value is reported by a later call that uses the
   policy, not by this function.

.. cpp:function:: int botan_tls_policy_view_text(botan_tls_policy_t policy, \
                  botan_view_ctx ctx, botan_view_str_fn view)

   View the main settings of the policy as text (``Policy::to_string``), one
   ``key = value`` line per setting, using the key names of ``Text_Policy``.
   Not every setting is included.

.. cpp:function:: int botan_tls_policy_destroy(botan_tls_policy_t policy)

   Destroy the object.

TLS Credentials
^^^^^^^^^^^^^^^^

.. cpp:type:: opaque* botan_tls_credentials_t

   An opaque data type holding what a TLS endpoint needs to authenticate the
   peer and itself: trust anchors and CRLs for verifying the peer's certificate
   chain, and certificate chains with private keys for authenticating this side
   (as a server, or as a client when the server requests a client certificate).

   Certificates and CRLs passed to the setters are copied and a private key is
   shared with the object, so the handles may be destroyed after the call. The
   object may be shared by any
   number of channels, which keep it alive, and its setters may be called at any
   time; later handshakes see the change. It is not synchronized, so modifying
   it while a channel on another thread uses it is a data race. Don't mess with
   it.

.. cpp:function:: int botan_tls_credentials_init(botan_tls_credentials_t* creds)

   Create an empty credentials object with no trust anchors and no certificate
   chains.

.. cpp:function:: int botan_tls_credentials_add_trusted_cert(botan_tls_credentials_t creds, \
                  botan_x509_cert_t cert)

   Add a certificate as a trust anchor for verifying the peer.

.. cpp:function:: int botan_tls_credentials_add_crl(botan_tls_credentials_t creds, botan_x509_crl_t crl)

   Add a CRL to the revocation data consulted when verifying the peer. Note that
   the default policy requires revocation information for the peer's certificates
   (``require_cert_revocation_info``), so without CRLs or stapled OCSP responses
   verification fails unless the policy relaxes that requirement.

.. cpp:function:: int botan_tls_credentials_add_trusted_dir(botan_tls_credentials_t creds, const char* path)

   Add every certificate found in the files below the directory ``path``
   (searched recursively; files that do not contain a certificate are skipped)
   as a trust anchor, as ``Botan::Certificate_Store_In_Memory`` does. All of them
   are loaded at once and kept in memory for the lifetime of the credentials
   object. Returns
   ``BOTAN_FFI_ERROR_BAD_PARAMETER`` if no certificate was found, which includes
   a directory that does not exist or cannot be read, and
   ``BOTAN_FFI_ERROR_NOT_IMPLEMENTED`` in a build without filesystem support.

.. cpp:function:: int botan_tls_credentials_use_system_store(botan_tls_credentials_t creds)

   Also trust the certificates in the operating system's certificate store
   (``Botan::System_Certificate_Store``). Returns
   ``BOTAN_FFI_ERROR_NOT_IMPLEMENTED`` in a build without the ``certstor_system``
   module.

.. cpp:function:: int botan_tls_credentials_add_cert_chain(botan_tls_credentials_t creds, \
                  const botan_x509_cert_t* chain, size_t chain_len, botan_privkey_t key)

   Add a certificate chain, leaf first, together with the private key of the leaf
   certificate. The chain must contain at least one certificate. The certificates
   are copied; the key object is shared between the key handle and the
   credentials, so the handle may be destroyed afterwards and a key that cannot be
   exported, such as a hardware backed key, can be used. Returns
   ``BOTAN_FFI_ERROR_BAD_PARAMETER`` if ``chain_len`` is 0 or the key does not
   belong to the leaf certificate.

   Several chains may be added, for instance one with an RSA and one with an ECDSA
   key, or chains for different server names. A channel uses the first chain whose
   key type the peer accepts. A server that has a chain whose leaf certificate
   matches the server name the client asked for offers only such chains. If the
   peer named acceptable certificate authorities, a chain with a certificate issued
   by one of them is preferred.

.. cpp:function:: int botan_tls_credentials_destroy(botan_tls_credentials_t creds)

   Destroy the object.

TLS Session Managers
^^^^^^^^^^^^^^^^^^^^^

.. cpp:type:: opaque* botan_tls_session_manager_t

   An opaque data type for a store of session resumption information
   (``Botan::TLS::Session_Manager``). It may be shared by any number of channels,
   which keep it alive; the in-memory manager synchronizes its own state. Don't
   mess with it.

.. cpp:function:: int botan_tls_session_manager_init_memory(botan_tls_session_manager_t* mgr, \
                  botan_rng_t rng, size_t max_sessions)

   Create a session manager that keeps at most ``max_sessions`` sessions in memory
   (``Botan::TLS::Session_Manager_In_Memory``; 0 means no limit). ``rng`` may be
   NULL, in which case an internal system RNG is used. The manager keeps its own
   reference to a non-NULL ``rng``, so the handle may be destroyed after the call;
   the RNG object then lives on until the manager and every channel using the
   manager have been destroyed.

.. cpp:function:: int botan_tls_session_manager_init_noop(botan_tls_session_manager_t* mgr)

   Create a session manager that stores nothing
   (``Botan::TLS::Session_Manager_Noop``), which disables session resumption.

.. cpp:function:: int botan_tls_session_manager_destroy(botan_tls_session_manager_t mgr)

   Destroy the object.

TLS Versions and Alerts
^^^^^^^^^^^^^^^^^^^^^^^^

The protocol version codes ``BOTAN_TLS_VERSION_TLS_12`` (0x0303) and
``BOTAN_TLS_VERSION_TLS_13`` (0x0304) and the alert codes ``BOTAN_TLS_ALERT_*``
(for example ``BOTAN_TLS_ALERT_CLOSE_NOTIFY``, ``BOTAN_TLS_ALERT_BAD_CERTIFICATE``)
use the values of the wire encoding.

.. cpp:function:: int botan_tls_version_is_available(uint16_t version_code)

   Returns 1 if the protocol version is compiled into the library (modules
   ``tls12`` and ``tls13`` respectively), 0 for any other value. Never fails.

.. cpp:function:: int botan_tls_ciphersuite_view_name(uint16_t ciphersuite_code, \
                  botan_view_ctx ctx, botan_view_str_fn view)

   View the name of a ciphersuite code as the library spells it, which is the
   IANA name without the ``TLS_`` prefix, for example ``AES_128_GCM_SHA256`` for
   0x1301. Returns ``BOTAN_FFI_ERROR_NO_VALUE`` for an unknown code.

TLS Callbacks
^^^^^^^^^^^^^^

.. cpp:type:: opaque* botan_tls_callbacks_t

   The table of functions through which a channel talks to the application. It
   carries no application state: the context pointer given to the channel
   constructor is passed as the first argument of every callback, so one
   callbacks object can serve any number of channels. A channel copies the table
   when it is created. All callbacks run synchronously on the thread that called
   the channel function, the data pointers they receive are valid only during
   the call, and a callback returns 0 to continue or any other value to abort
   the connection (see the channel functions for the consequences). Don't mess
   with it.

   The callback types are:

   * ``int (*botan_tls_emit_data_fn)(void* ctx, const uint8_t data[], size_t len)``:
     ciphertext to send to the peer, in order.
   * ``int (*botan_tls_record_received_fn)(void* ctx, uint64_t seq_no, const uint8_t data[], size_t len)``:
     application data received from the peer.
   * ``int (*botan_tls_alert_received_fn)(void* ctx, uint16_t alert_code, int is_fatal)``:
     an alert received from the peer; after a fatal alert the channel is closed.
   * ``int (*botan_tls_handshake_complete_fn)(void* ctx)``: the handshake completed
     (``Botan::TLS::Callbacks::tls_session_activated``); ``botan_tls_channel_send``
     may be called from inside it.

.. cpp:function:: int botan_tls_callbacks_init(botan_tls_callbacks_t* cb, botan_tls_emit_data_fn emit_data, \
                  botan_tls_record_received_fn record_received, botan_tls_alert_received_fn alert_received)

   Create a callbacks object with the three mandatory callbacks, none of which
   may be NULL.

.. cpp:function:: int botan_tls_callbacks_set_handshake_complete(botan_tls_callbacks_t cb, \
                  botan_tls_handshake_complete_fn fn)

   Set or (with NULL) remove the handshake completion callback.

.. cpp:function:: int botan_tls_callbacks_destroy(botan_tls_callbacks_t cb)

   Destroy the object. Channels created from it are unaffected.

TLS Channels
^^^^^^^^^^^^^

.. cpp:type:: opaque* botan_tls_channel_t

   A TLS client or server endpoint (``Botan::TLS::Client`` / ``Server``) for a
   stream transport. The application feeds bytes from the peer into
   ``botan_tls_channel_received_data`` and receives bytes for the peer through
   the emit_data callback; it sends plaintext with ``botan_tls_channel_send`` and
   receives plaintext through the record_received callback. Don't mess with it.

   Callbacks run from inside ``botan_tls_channel_init_client`` (which emits the
   ClientHello), ``received_data``, ``send``, ``send_alert`` and ``close``. The
   library also emits records of its own (key updates, session tickets,
   alerts), so emit_data may run inside any ``received_data`` or ``send`` call.

   A record_received, alert_received or handshake_complete callback returning
   nonzero makes the channel send a fatal internal_error alert if it can still
   send (after an alert from the peer that closed the channel nothing is sent
   and the peer's alert stays the last one), close, and the function in
   progress returns ``BOTAN_FFI_ERROR_TLS_ERROR``. An emit_data callback
   returning nonzero marks the channel as failed: the function in progress
   returns ``BOTAN_FFI_ERROR_TLS_ERROR``,
   ``botan_tls_channel_is_closed`` returns 1 and further ``send``,
   ``send_alert``, ``received_data`` and ``close`` calls return
   ``BOTAN_FFI_ERROR_INVALID_OBJECT_STATE``.

   From inside record_received and handshake_complete the application may call
   ``botan_tls_channel_send``, ``send_alert`` and the query functions on the same
   channel. It must not call ``received_data``, ``close`` or ``destroy`` from
   inside any callback of the channel, and nothing at all from inside emit_data;
   these cases return ``BOTAN_FFI_ERROR_INVALID_OBJECT_STATE``.

   A channel and the callbacks it runs are used by one thread at a time. The
   policy, credentials and session manager it was created with may be shared
   with other channels and threads.

.. cpp:function:: int botan_tls_channel_init_client(botan_tls_channel_t* chan, botan_tls_callbacks_t callbacks, \
                  void* ctx, botan_tls_policy_t policy, botan_tls_credentials_t creds, \
                  botan_tls_session_manager_t sessions, botan_rng_t rng, const char* server_name, \
                  uint16_t server_port, uint16_t offer_version, const char* const* alpn_protocols, \
                  size_t alpn_count, uint32_t flags)

   Create a TLS client and start the handshake; the ClientHello is passed to
   emit_data before this function returns. ``ctx`` is passed to every callback
   and may be NULL. ``policy``, ``creds`` and ``sessions`` are shared with the
   channel, which keeps them alive; ``sessions`` may be NULL to disable
   resumption. ``rng`` may be NULL (an internal system RNG is used); otherwise it
   is shared with the channel, which keeps it alive.
   ``server_name`` is the server's DNS name, used for SNI, hostname verification
   and as part of the session lookup key, and must not be empty;
   ``server_port`` completes the lookup key (0 if unknown). ``offer_version`` is
   ``BOTAN_TLS_VERSION_TLS_13``, ``BOTAN_TLS_VERSION_TLS_12`` or 0 for the newest
   version in this build; a version that is not compiled in, or 0 in a build
   without any TLS version, returns ``BOTAN_FFI_ERROR_NOT_IMPLEMENTED``, one the
   policy forbids ``BOTAN_FFI_ERROR_BAD_PARAMETER``. ``alpn_protocols`` lists
   ``alpn_count``
   protocol names to offer, most preferred first (NULL with 0 offers none).
   ``flags`` must be 0.

.. cpp:function:: int botan_tls_channel_init_server(botan_tls_channel_t* chan, botan_tls_callbacks_t callbacks, \
                  void* ctx, botan_tls_policy_t policy, botan_tls_credentials_t creds, \
                  botan_tls_session_manager_t sessions, botan_rng_t rng, \
                  const char* const* alpn_protocols, size_t alpn_count, uint32_t flags)

   Create a TLS server. Parameters as for the client, except that ``creds`` must
   contain at least one certificate chain with key (trust anchors are needed only
   if the policy requests client certificates) and ``alpn_protocols`` lists the
   protocols the server supports, most preferred first: the first one the client
   also offers is selected; with an empty list client ALPN offers are ignored; if
   the client offers ALPN and no protocol matches, the handshake fails with
   ``BOTAN_TLS_ALERT_NO_APPLICATION_PROTOCOL``. The protocol version is chosen
   from the ClientHello within the limits of the policy; a policy that allows no
   version returns ``BOTAN_FFI_ERROR_INVALID_OBJECT_STATE``. Nothing is emitted
   before the first ``received_data`` call.

.. cpp:function:: int botan_tls_channel_received_data(botan_tls_channel_t chan, const uint8_t data[], \
                  size_t len, size_t* bytes_needed)

   Feed bytes received from the peer; any number of callbacks may run before it
   returns. ``bytes_needed`` (may be NULL) receives a hint how many more bytes
   complete the current record. Returns ``BOTAN_FFI_ERROR_TLS_ERROR`` if the
   peer's data or a callback caused a fatal alert, or if ``emit_data`` failed
   during a call that would otherwise have succeeded (the channel is then
   closed; see ``botan_tls_channel_get_last_alert``),
   ``BOTAN_FFI_ERROR_INVALID_INPUT`` or ``BOTAN_FFI_ERROR_BAD_MAC`` for
   undecodable or unauthentic records. After a fatal alert the channel ignores
   further data. After ``botan_tls_channel_close`` a TLS 1.2 channel rejects
   further handshake or application data with ``BOTAN_FFI_ERROR_TLS_ERROR``; a
   TLS 1.3 channel keeps reading and returns
   ``BOTAN_FFI_ERROR_INVALID_OBJECT_STATE`` for a handshake message it would have
   to answer. After an orderly close_notify exchange a TLS 1.2 channel still
   decodes incoming records and reports errors for damaged data.

.. cpp:function:: int botan_tls_channel_send(botan_tls_channel_t chan, const uint8_t data[], size_t len)

   Encrypt and emit application data. Requires ``botan_tls_channel_is_active``,
   otherwise returns ``BOTAN_FFI_ERROR_INVALID_OBJECT_STATE``.

.. cpp:function:: int botan_tls_channel_send_alert(botan_tls_channel_t chan, uint16_t alert_code, int is_fatal)

   Send an alert with the given code (0 to 255, otherwise
   ``BOTAN_FFI_ERROR_BAD_PARAMETER``) and level. In TLS 1.2 a fatal alert closes
   the channel. TLS 1.3 sends every alert other than close_notify and
   user_canceled as fatal and closes the channel whatever ``is_fatal`` says, and
   sends those two with the level given, closing nothing for user_canceled and
   only the sending side for close_notify; ``get_last_alert`` reports the level
   actually sent. On a closed channel the call succeeds, emits nothing and
   records no alert. A server that speaks only TLS 1.2 emits nothing until the
   client's first handshake record has arrived (see ``botan_tls_channel_close``);
   a fatal alert closes the channel all the same.

.. cpp:function:: int botan_tls_channel_close(botan_tls_channel_t chan)

   Send a close_notify alert and stop sending. In TLS 1.2 the channel is then
   closed. In TLS 1.3 it keeps reading until the peer's close_notify arrives; a
   Botan peer answers a close_notify with its own at once, so after the exchange
   both sides are closed. Closing a closed channel succeeds and emits nothing. A
   server that speaks only TLS 1.2, by policy or build, cannot send anything
   until the client's first handshake record has arrived; closing it before that
   emits nothing and records no alert, but the channel is closed.

.. cpp:function:: int botan_tls_channel_is_handshake_complete(botan_tls_channel_t chan)

   Returns 1 once the handshake completed and the peer was authenticated, 0
   otherwise.

.. cpp:function:: int botan_tls_channel_is_active(botan_tls_channel_t chan)

   Returns 1 if application data can be sent now. Note that a TLS 1.3 server is
   active before it has verified the client's Finished message.

.. cpp:function:: int botan_tls_channel_is_closed(botan_tls_channel_t chan)

   Returns 1 if the connection is closed in both directions, after a fatal alert
   or after a transport failure.

.. cpp:function:: int botan_tls_channel_is_closed_for_reading(botan_tls_channel_t chan)

   Returns 1 if no more data is expected from the peer.

.. cpp:function:: int botan_tls_channel_is_closed_for_writing(botan_tls_channel_t chan)

   Returns 1 if no more data may be sent.

The following getters describe the negotiated session and return
``BOTAN_FFI_ERROR_INVALID_OBJECT_STATE`` until the handshake completed.

.. cpp:function:: int botan_tls_channel_get_protocol_version(botan_tls_channel_t chan, uint16_t* version_code)

   The negotiated protocol version.

.. cpp:function:: int botan_tls_channel_get_ciphersuite(botan_tls_channel_t chan, uint16_t* ciphersuite_code)

   The negotiated ciphersuite code (see ``botan_tls_ciphersuite_view_name``).

.. cpp:function:: int botan_tls_channel_was_resumed(botan_tls_channel_t chan)

   Returns 1 if the session was resumed from an earlier one, 0 after a full
   handshake.

.. cpp:function:: int botan_tls_channel_view_application_protocol(botan_tls_channel_t chan, \
                  botan_view_ctx ctx, botan_view_str_fn view)

   View the application protocol negotiated via ALPN, or
   ``BOTAN_FFI_ERROR_NO_VALUE`` if none was negotiated.

.. cpp:function:: int botan_tls_channel_peer_cert_count(botan_tls_channel_t chan, size_t* count)

   The number of certificates in the peer's chain, 0 if the peer sent none.

.. cpp:function:: int botan_tls_channel_peer_cert(botan_tls_channel_t chan, size_t index, botan_x509_cert_t* cert)

   A copy of the index-th certificate of the peer's chain (0 = the peer's own
   certificate), owned by the caller. Returns ``BOTAN_FFI_ERROR_OUT_OF_RANGE``
   past the end.

.. cpp:function:: int botan_tls_channel_get_last_alert(botan_tls_channel_t chan, uint16_t* alert_code, \
                  int* was_fatal, int* from_peer)

   The last alert sent or received on this channel: its code, whether it was
   fatal and whether it came from the peer (1) or was sent by this channel (0),
   including alerts the library sent because of a protocol error or a failing
   callback. Only alerts that reached ``emit_data`` count as sent; the
   close_notify with which the library answers the peer's close_notify is not
   recorded, so after a shutdown started by the peer the last alert is the
   peer's. Returns ``BOTAN_FFI_ERROR_NO_VALUE`` if no alert occurred. Any output
   pointer may be NULL. Usable at any time.

.. cpp:function:: int botan_tls_channel_destroy(botan_tls_channel_t chan)

   Destroy the channel. Sends nothing and invokes no callback; call
   ``botan_tls_channel_close`` first for an orderly shutdown. Returns
   ``BOTAN_FFI_ERROR_INVALID_OBJECT_STATE`` when called from inside one of the
   channel's callbacks.
