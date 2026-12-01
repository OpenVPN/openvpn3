#include "test_common.hpp"

#include <openvpn/buffer/bufstr.hpp>

#include <array>
#include <cstdint>

using namespace openvpn;

struct align_test
{
    int i = 42;
};

// Test align_as
template <typename T>
void realign_test(BufferAllocated &buf, std::size_t headroom)
{
    constexpr std::size_t at_align = alignof(T);
    const std::size_t at_misalign = headroom;
    const std::size_t at_align_ex = at_misalign & ~(at_align - 1);

    buf.write_alloc(at_misalign);
    buf.read_alloc(at_misalign);
    EXPECT_EQ(buf.offset(), at_misalign);

    align_test at;
    std::memcpy(buf.write_alloc(sizeof(at)), &at, sizeof(at));
    EXPECT_EQ(buf.offset(), at_misalign);

    auto ptr = align_as<align_test>(buf); // Align the buffer contents

    EXPECT_EQ(ptr->i, 42);
    EXPECT_EQ(buf.offset(), at_align_ex); // Nearest aligned offset

    std::cout << "Aligning buffer: " << at_misalign << " -> " << at_align_ex << '\n';
}

TEST(Buffer, BufferAlignas)
{
    constexpr std::size_t test_lim = std::numeric_limits<std::size_t>::digits;
    for (auto i = std::size_t(0); i < test_lim; ++i)
    {
        BufferAllocated buf(test_lim * 2);
        realign_test<align_test>(buf, i);
    }
}

// test equality of Buffer and ConstBuffer
TEST(Buffer, ConstBufferRef1)
{
    static unsigned char hello[] = "hello world";
    Buffer buf(hello, sizeof(hello) - 1, true);
    const ConstBuffer &cbuf = const_buffer_ref(buf);
    EXPECT_EQ(cbuf.size(), 11U);
    EXPECT_EQ(buf_to_string(buf), buf_to_string(cbuf));
}

// test equality of BufferAllocatedRc and ConstBuffer
TEST(Buffer, ConstBufferRef2)
{
    BufferAllocated buf(64);
    buf_append_string(buf, "hello world");
    const ConstBuffer &cbuf = const_buffer_ref(buf);
    EXPECT_EQ(cbuf.size(), 11U);
    EXPECT_EQ(buf_to_string(buf), buf_to_string(cbuf));
}

// test ConstBufferType with an explicitly const type
TEST(Buffer, MyConstBuffer1)
{
    using MyConstBuffer = ConstBufferType<const char>;
    static const char hello[] = "hello world";
    const MyConstBuffer cbuf(hello, sizeof(hello) - 1, true);
    EXPECT_EQ(cbuf.size(), 11U);
    EXPECT_EQ(std::string(cbuf.c_data(), cbuf.size()), "hello world");
}

// Test read access and bounds check on ConstBufferType
TEST(Buffer, ConstBufferAccess1)
{
    constexpr char data[] = "hello world";
    ConstBufferType<char> cbuf(data, sizeof(data) - 1, true);
    EXPECT_EQ(cbuf[0], 'h');
    EXPECT_EQ(cbuf[10], 'd');
    EXPECT_THROW(cbuf[11], BufferException);
}

// Test read access and bounds check on ConstBufferType
TEST(Buffer, ConstBufferAccess2)
{
    constexpr char data[] = "hello world";
    ConstBufferType<char> cbuf(data, sizeof(data) - 1, true);

    while (cbuf.empty() == false)
    {
        auto back = cbuf[cbuf.size() - 1];
        EXPECT_EQ(cbuf.pop_back(), back);
    }

    EXPECT_THROW(cbuf.pop_back(), BufferException);
    EXPECT_THROW(cbuf[0], BufferException);
    EXPECT_THROW(cbuf[1], BufferException);
    EXPECT_THROW(cbuf[11], BufferException);
    EXPECT_THROW(cbuf[12], BufferException);
}

// Test read access and bounds check on ConstBufferType
TEST(Buffer, ConstBufferAccess3)
{
    constexpr char data[] = "hello world";
    ConstBufferType<char> cbuf(data, sizeof(data) - 1, true);

    while (cbuf.empty() == false)
    {
        auto front = cbuf[0];
        EXPECT_EQ(cbuf.pop_front(), front);
    }

    EXPECT_THROW(cbuf.pop_front(), BufferException);
    EXPECT_THROW(cbuf[0], BufferException);
    EXPECT_THROW(cbuf[1], BufferException);
    EXPECT_THROW(cbuf[11], BufferException);
    EXPECT_THROW(cbuf[12], BufferException);
}

// Test read access and bounds check
TEST(Buffer, BufferAccess1)
{
    char data[] = "hello world";
    BufferType<char> buf(data, sizeof(data) - 1, true);
    EXPECT_EQ(buf[0], 'h');
    EXPECT_EQ(buf[10], 'd');
    EXPECT_THROW(buf[11], BufferException);
}

// Test read/write access and bounds check
TEST(Buffer, BufferAccess2)
{
    char data[] = "hello world";
    BufferType<char> buf(data, sizeof(data) - 1, true);
    buf[0] = 'j';
    EXPECT_EQ(buf[0], 'j');
    EXPECT_EQ(buf[4], 'o');
    EXPECT_THROW(buf[-1], BufferException);
    EXPECT_THROW(buf[20], BufferException);
}

// Test push/pop and bounds check
TEST(Buffer, BufferAccess3)
{
    char data1[] = "hello world";
    char data2[sizeof(data1)];
    BufferType<char> buf1(data1, sizeof(data1) - 1, true);
    BufferType<char> buf2(data2, sizeof(data2) - 1, false);

    auto items = buf1.size();
    while (items--)
    {
        buf2.push_back(buf1.pop_front());
    }

    buf2[0] = 'j';
    EXPECT_EQ(buf2[0], 'j');
    EXPECT_EQ(buf2[4], 'o');
    EXPECT_THROW(buf2[-1], BufferException);
    EXPECT_THROW(buf2[20], BufferException);
}

// Test push/pop and bounds check
TEST(Buffer, BufferAccess4)
{
    char data1[] = "hello world";
    char data2[sizeof(data1)];
    BufferType<char> buf1(data1, sizeof(data1) - 1, true);
    BufferType<char> buf2(data2, sizeof(data2) - 1, false);

    auto items = buf1.size();
    while (items--)
    {
        buf2.push_back(buf1.pop_front());
    }

    items = buf2.size();
    while (items--)
    {
        buf1.push_front(buf2.pop_back());
    }

    buf1[0] = 'j';
    EXPECT_EQ(buf1[0], 'j');
    EXPECT_EQ(buf1[4], 'o');
    EXPECT_THROW(buf1[-1], BufferException);
    EXPECT_THROW(buf1[20], BufferException);
}

// Test read access and bounds check
TEST(Buffer, AllocBufferAccess1)
{
    BufferAllocated buf(64);
    buf_append_string(buf, "hello world");
    EXPECT_EQ(buf[0], 'h');
    EXPECT_EQ(buf[10], 'd');
    EXPECT_THROW(buf[11], BufferException);
}

// Test read/write access and bounds check
TEST(Buffer, AllocBufferAccess2)
{
    BufferAllocated buf(64, BufAllocFlags::CONSTRUCT_ZERO | BufAllocFlags::DESTRUCT_ZERO);
    buf_append_string(buf, "hello world");

    buf[0] = 'j';
    EXPECT_EQ(buf[0], 'j');
    EXPECT_EQ(buf[4], 'o');
    EXPECT_THROW(buf[-1], BufferException);
    EXPECT_THROW(buf[20], BufferException);
}

// Test read/write access and bounds check
TEST(Buffer, AllocBufferAccess3)
{
    char data[] = "hello world";
    BufferType<char> buf1(data, sizeof(data) - 1, true);
    BufferAllocated buf(sizeof(data));

    auto items = buf1.size();
    while (items--)
    {
        buf.push_back(buf1.pop_front());
    }

    buf[0] = 'j';
    EXPECT_EQ(buf[0], 'j');
    EXPECT_EQ(buf[4], 'o');
    EXPECT_THROW(buf[-20], BufferException);
    EXPECT_THROW(buf[20], BufferException);
}

// Test pop_front
TEST(Buffer, AllocBufferPopFront)
{
    BufferAllocated buf(64);
    buf_append_string(buf, "hello world");

    while (buf.pop_front() != 'd')
        ;
    EXPECT_THROW(buf.pop_front(), BufferException);
}

// Test advance
TEST(Buffer, AllocBufferAdvance1)
{
    BufferAllocated buf(64);
    buf_append_string(buf, "hello world");

    do
    {
        buf.advance(1);
    } while (buf.front() != 'd');

    EXPECT_EQ(buf[0], 'd');
    EXPECT_EQ(buf.back(), 'd');
    EXPECT_EQ(buf.pop_front(), 'd');
    EXPECT_THROW(buf.pop_front(), BufferException);
}

// Test advance
TEST(Buffer, AllocBufferAdvance2)
{
    constexpr char data[] = "hello world";
    BufferAllocated buf(64);
    buf_append_string(buf, data);

    EXPECT_THROW(buf.advance(sizeof(data)), BufferException);
}

// Test advance
TEST(Buffer, AllocBufferAdvance3)
{
    constexpr char data[] = "hello world";
    BufferAllocated buf(64);
    buf_append_string(buf, data);

    buf.advance(sizeof(data) - 2);

    EXPECT_EQ(buf[0], 'd');
    EXPECT_EQ(buf.back(), 'd');
    EXPECT_EQ(buf.pop_front(), 'd');
    EXPECT_THROW(buf.pop_front(), BufferException);
}

// Test remaining()
TEST(Buffer, AllocBufferRemaining)
{
    BufferAllocated buf(64);

    for (auto remaining = buf.remaining();
         remaining > 0;
         --remaining)
    {
        buf.push_back('X');
        EXPECT_EQ(remaining - 1, buf.remaining());
        EXPECT_EQ(buf.back(), 'X');
    }
    EXPECT_THROW(buf.push_back('X'), BufferException);
}

// Test init_headroom()
TEST(Buffer, AllocBufferInitHeadroom)
{
    BufferAllocated buf(64);

    EXPECT_EQ(buf.remaining(), 64);
    buf.init_headroom(32);
    EXPECT_EQ(buf.remaining(), 32);

    for (auto remaining = buf.remaining();
         remaining > 0;
         --remaining)
    {
        buf.push_back('X');
        EXPECT_EQ(remaining - 1, buf.remaining());
        EXPECT_EQ(buf.back(), 'X');
    }
    EXPECT_THROW(buf.push_back('X'), BufferException);
}

// Test reset_offset()
TEST(Buffer, AllocBufferResetOffset)
{
    BufferAllocated buf(64);

    EXPECT_EQ(buf.remaining(), 64);

    for (auto remaining = buf.remaining();
         remaining > 0;
         --remaining)
    {
        buf.push_back('X');
        EXPECT_EQ(remaining - 1, buf.remaining());
        EXPECT_EQ(buf.back(), 'X');
    }
    EXPECT_THROW(buf.push_back('X'), BufferException);

    buf.reset_offset(32);
    EXPECT_EQ(0, buf.remaining());

    buf.reset_offset(16);
    EXPECT_EQ(0, buf.remaining());
}

// Test reset_size()
TEST(Buffer, AllocBufferResetSize)
{
    BufferAllocated buf(64);

    EXPECT_EQ(buf.remaining(), 64);

    for (auto remaining = buf.remaining();
         remaining > 0;
         --remaining)
    {
        buf.push_back('X');
        EXPECT_EQ(remaining - 1, buf.remaining());
        EXPECT_EQ(buf.back(), 'X');
    }
    EXPECT_THROW(buf.push_back('X'), BufferException);
    buf.reset_size();
    EXPECT_THROW(buf.back(), BufferException);
    buf.push_back('X');
    EXPECT_EQ(buf.back(), 'X');
}

// Test read()
TEST(Buffer, AllocBufferRead1)
{
    constexpr char data[] = "hello world";
    BufferAllocated buf(64);
    buf_append_string(buf, data);

    char raw[sizeof(data) - 1];

    buf.read(raw, sizeof(raw));

    EXPECT_EQ(memcmp(raw, data, sizeof(raw)), 0);
}

TEST(Buffer, PrependAlloc)
{
    BufferAllocated buf(64);
    buf_append_string(buf, "hello world");
    EXPECT_EQ(buf.offset(), 0U);

    buf.prepend_alloc(5);
    EXPECT_EQ(buf.size(), 16U);
    EXPECT_EQ(buf.remaining(), 48U);
}


TEST(Buffer, PrependAlloc2)
{
    BufferAllocated buf(64);
    EXPECT_EQ(buf.offset(), 0U);
    buf.init_headroom(2);
    EXPECT_EQ(buf.offset(), 2U);
    buf_append_string(buf, "hello world");
    EXPECT_EQ(buf.offset(), 2U);

    buf.prepend_alloc(5);
    EXPECT_EQ(buf.offset(), 0U);
    EXPECT_EQ(buf.size(), 16U);
    EXPECT_EQ(buf.remaining(), 48U);
}


TEST(Buffer, PrependAllocFits)
{
    BufferAllocated buf(64);
    EXPECT_EQ(buf.offset(), 0U);
    buf.init_headroom(5);
    EXPECT_EQ(buf.offset(), 5U);
    buf_append_string(buf, "hello world");
    EXPECT_EQ(buf.offset(), 5U);

    buf.prepend_alloc(5);
    EXPECT_EQ(buf.offset(), 0U);
    EXPECT_EQ(buf.size(), 16U);
    EXPECT_EQ(buf.remaining(), 48U);
}

TEST(Buffer, PrependAllocFail)
{
    BufferAllocated buf(11);
    buf_append_string(buf, "hello world");

    EXPECT_THROW(buf.prepend_alloc(5), std::exception);
    EXPECT_EQ(buf.size(), 11U);
    EXPECT_EQ(buf.remaining(), 0U);
}

TEST(Buffer, PrependAllocFail2)
{
    BufferAllocated buf(14);
    buf_append_string(buf, "hello world");

    EXPECT_THROW(buf.prepend_alloc(5), std::exception);
    EXPECT_EQ(buf.size(), 11U);
    EXPECT_EQ(buf.remaining(), 3U);
}

TEST(Buffer, Realign)
{
    BufferAllocated buf(64);
    buf_append_string(buf, "hello world");

    buf.advance(5);
    EXPECT_EQ(buf.c_data_raw()[0], 'h');

    buf.realign(0);

    EXPECT_EQ(buf[0], ' ');
    EXPECT_EQ(buf[5], 'd');
    EXPECT_THROW(buf[6], BufferException);
    EXPECT_EQ(buf.size(), 6U);
    EXPECT_EQ(buf.c_data_raw()[0], ' ');
}

TEST(Buffer, Realign2)
{
    BufferAllocated buf(64);
    buf_append_string(buf, "hello world");

    EXPECT_EQ(buf.c_data_raw()[0], 'h');

    buf.realign(5);

    EXPECT_EQ(buf.c_data_raw()[5], 'h');
    EXPECT_EQ(buf[0], 'h');
    EXPECT_EQ(buf.size(), 11U);
}

TEST(Buffer, Realign3)
{
    BufferAllocated buf(11);
    buf_append_string(buf, "hello world");

    EXPECT_EQ(buf.c_data_raw()[0], 'h');

    buf.realign(5);

    EXPECT_EQ(buf.c_data_raw()[5], 'h');
    EXPECT_EQ(buf[0], 'h');
    EXPECT_EQ(buf.size(), 11U);
    EXPECT_EQ(buf.offset(), 5U);
}

TEST(Buffer, Realign4)
{
    BufferAllocated buf(32);
    buf.realign(7U);
    buf_append_string(buf, "hello world");
    EXPECT_EQ(buf.offset(), 7U);
    buf.realign(0);

    EXPECT_EQ(buf.c_data_raw()[0], 'h');
    EXPECT_EQ(buf[0], 'h');
    EXPECT_EQ(buf.offset(), 0);
}

/*
   We need to be sure the object is in a useable state after a move operation. This
   reflects implied expectations in our codebase and does not violate the standard. The
   following tests are to ensure that the object is in a usable state after a move
   operation. The invariants of the object will be checked in unit tests post-move and
   the PR and relevant notes will be noted in Coverity and the codebase. The goal is
   to ensure such use cases do not lead to undefined behavior. The preexisting move
   implementation is correct and the object is in a valid state post-move. This set
   of tests seeks to ensure that stays true.

   The standard says:

   C++11 Standard, Section 12.8/32: "If the parameter is a non-const lvalue reference
   to a non-volatile object type or a non-const rvalue reference to a non-volatile
   object type, the implicit move constructor ([class.copy.ctor], [class.copy.ctor]/2)
   and the implicit move assignment operator ([class.copy.assign], [class.copy.assign]/2)
   are invoked to initialize the parameter object or to assign to it, respectively. The
   object referred to by the rvalue expression is guaranteed to be left in a valid but
   unspecified state."
*/

TEST(Buffer, InvariantsAfterMoveSafe)
{
    BufferAllocated buf(32);
    buf_append_string(buf, "hello world");

    const BufferAllocated buf2(std::move(buf));

    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf.size(), 0U);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf.capacity(), 0U);
    // coverity[USE_AFTER_MOVE]
    EXPECT_THROW(buf[0], BufferException);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf.c_data(), nullptr);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf.c_data_raw(), nullptr);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf.data(), nullptr);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf.data_raw(), nullptr);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf.offset(), 0U);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf.remaining(), 0U);
}

TEST(Buffer, PushBackAfterMoveSafe)
{
    BufferAllocated buf(32);
    buf_append_string(buf, "hello world");

    BufferAllocated buf2(std::move(buf));
    buf.realloc(11);
    buf.push_back('X');

    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf2.size(), 11U);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf2[0], 'h');
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf2[10], 'd');
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf[0], 'X');
}

TEST(Buffer, AppendAfterMoveSafe)
{
    BufferAllocated buf(32);
    buf_append_string(buf, "hello world");

    BufferAllocated buf2(std::move(buf));
    auto buf3 = BufferAllocated(32);
    buf_append_string(buf3, "hello again");
    buf = buf3;

    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf2.size(), 11U);
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf2[0], 'h');
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf2[10], 'd');
    // coverity[USE_AFTER_MOVE]
    EXPECT_EQ(buf, buf3);
}

// A buffer of no capacity holds no allocation, so a copy of no bytes into
// or out of one hands memcpy() a nullptr.
TEST(Buffer, ZeroLengthCopyOnUnallocatedBuffer)
{
    const BufferPtr empty = buf_from_string(std::string());
    EXPECT_EQ(empty->size(), 0U);
    EXPECT_EQ(empty->c_data_raw(), nullptr);

    BufferAllocated buf;
    unsigned char byte = 'x';

    buf.write(&byte, 0);
    buf.prepend(&byte, 0);
    buf.read(&byte, 0);

    EXPECT_EQ(buf.size(), 0U);
    EXPECT_EQ(buf.capacity(), 0U);
    EXPECT_EQ(buf.c_data_raw(), nullptr);
    EXPECT_EQ(byte, 'x');
}

// Same for the zeroing a buffer asks for on construction: there is nothing to
// zero, and memset() must not be asked to do it anyway.
TEST(Buffer, ConstructZeroAtZeroCapacity)
{
    const BufferAllocated buf(0, BufAllocFlags::CONSTRUCT_ZERO);

    EXPECT_EQ(buf.capacity(), 0U);
    EXPECT_EQ(buf.c_data_raw(), nullptr);
}

// write() and prepend() must not be given the buffer's own storage as source:
// making room may move or free it before the copy.
TEST(Buffer, WriteOwnBytesIsRejected)
{
    BufferAllocated buf(4, BufAllocFlags::GROW);
    buf_append_string(buf, "abcd");

    EXPECT_THROW(buf.write(buf.c_data(), buf.size()), BufferException);
    EXPECT_EQ(buf_to_string(buf), "abcd");
}

TEST(Buffer, WriteFromHeadroomIsRejected)
{
    BufferAllocated buf(9, BufAllocFlags::GROW);
    buf.init_headroom(3);
    buf_append_string(buf, "abcdef");

    EXPECT_THROW(buf.write(buf.c_data_raw(), 2), BufferException);
}

TEST(Buffer, PrependOwnBytesIsRejected)
{
    BufferAllocated buf(8);
    buf_append_string(buf, "abcd");

    EXPECT_THROW(buf.prepend(buf.c_data() + 2, 2), BufferException);
    EXPECT_EQ(buf_to_string(buf), "abcd");
}

// The storage check ends at capacity: a source that starts just past the end
// of the buffer's storage is someone else's memory and must be accepted.
TEST(Buffer, WriteFromJustPastStorageIsAccepted)
{
    std::array<unsigned char, 12> mem = {'-', '-', '-', '-', '-', '-', '-', '-', 'w', 'x', 'y', 'z'};
    Buffer buf(mem.data(), 8, false);

    buf.write(mem.data() + 8, 4);

    EXPECT_EQ(buf_to_string(buf), "wxyz");
}
