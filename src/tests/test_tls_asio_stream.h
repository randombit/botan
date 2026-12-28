/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TEST_TLS_ASIO_STREAM_H_
#define BOTAN_TEST_TLS_ASIO_STREAM_H_

#include "tests.h"

#if defined(BOTAN_HAS_TLS) && defined(BOTAN_HAS_TLS_ASIO_STREAM)
   #include <botan/asio_compat.h>
#endif

#if defined(BOTAN_FOUND_COMPATIBLE_BOOST_ASIO_VERSION)

   #include <botan/asio_stream.h>
   #include <functional>
   #include <utility>

namespace Botan_Tests {

/**
 * The TLS stream as the tests use it. Its asynchronous operations hide those
 * of Botan::TLS::Stream and hand it every completion handler as the same type.
 * Otherwise the stream's operations, and the ones they start on the next
 * layer, are compiled again for every lambda and bind expression a test
 * passes, which is most of what compiling these tests costs. For the same
 * reason async_read() and async_write() are to be used instead of the free
 * functions in boost::asio.
 *
 * Only completion handlers are accepted, no other completion tokens, and they
 * have to be copyable. The executor and the cancellation slot bound to a
 * handler are carried over, an allocator is not.
 */
template <class NextLayer, class ChannelT = Botan::TLS::Channel>
// NOLINTNEXTLINE(*-exception-escape) moving the next layer may throw
class Test_TLS_Stream : public Botan::TLS::Stream<NextLayer, ChannelT> {
   public:
      using Botan::TLS::Stream<NextLayer, ChannelT>::Stream;

      template <typename HandlerT>
      void async_handshake(Botan::TLS::Connection_Side side, HandlerT&& handler) {
         Base::async_handshake(side, erased<void(const boost::system::error_code&)>(std::forward<HandlerT>(handler)));
      }

      template <typename HandlerT>
      void async_shutdown(HandlerT&& handler) {
         Base::async_shutdown(erased<void(const boost::system::error_code&)>(std::forward<HandlerT>(handler)));
      }

      template <typename MutableBufferSequence, typename HandlerT>
      void async_read_some(const MutableBufferSequence& buffers, HandlerT&& handler) {
         Base::async_read_some(buffers, erased<Transfer>(std::forward<HandlerT>(handler)));
      }

      template <typename ConstBufferSequence, typename HandlerT>
      void async_write_some(const ConstBufferSequence& buffers, HandlerT&& handler) {
         Base::async_write_some(buffers, erased<Transfer>(std::forward<HandlerT>(handler)));
      }

      /**
       * boost::asio::async_read(), which reads until @p buffers are full
       */
      template <typename MutableBufferSequence, typename HandlerT>
      void async_read(const MutableBufferSequence& buffers, HandlerT&& handler) {
         boost::asio::async_read(*this, buffers, erased<Transfer>(std::forward<HandlerT>(handler)));
      }

      /**
       * boost::asio::async_read(), which reads until @p condition is met
       */
      template <typename MutableBufferSequence, typename CompletionConditionT, typename HandlerT>
      void async_read(const MutableBufferSequence& buffers, CompletionConditionT condition, HandlerT&& handler) {
         boost::asio::async_read(
            *this, buffers, std::move(condition), erased<Transfer>(std::forward<HandlerT>(handler)));
      }

      /**
       * boost::asio::async_write(), which writes all of @p buffers
       */
      template <typename ConstBufferSequence, typename HandlerT>
      void async_write(const ConstBufferSequence& buffers, HandlerT&& handler) {
         boost::asio::async_write(*this, buffers, erased<Transfer>(std::forward<HandlerT>(handler)));
      }

   private:
      using Base = Botan::TLS::Stream<NextLayer, ChannelT>;
      using Transfer = void(const boost::system::error_code&, std::size_t);

      /**
       * The handler is taken by reference all the way and moved only here.
       * Asio's composed operations pass themselves as the handler in the same
       * call that reads the buffers to transfer from them, so a handler taken
       * by value could be moved from before its buffers are read.
       */
      template <typename Signature, typename HandlerT>
      auto erased(HandlerT&& handler) {
         const auto executor = boost::asio::get_associated_executor(handler, this->get_executor());
         const auto slot = boost::asio::get_associated_cancellation_slot(handler);
         return boost::asio::bind_executor(
            executor,
            boost::asio::bind_cancellation_slot(slot, std::function<Signature>(std::forward<HandlerT>(handler))));
      }
};

}  // namespace Botan_Tests

#endif

#endif
