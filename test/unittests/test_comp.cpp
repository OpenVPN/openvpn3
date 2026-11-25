//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2012- OpenVPN Inc.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

#include <iostream>
#include <algorithm> // for std::min
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

#ifndef BLOCK_SIZE
#define BLOCK_SIZE 1500
#endif

#ifndef N_COMPRESS
#define N_COMPRESS 1
#endif

/**
   To test and compare speed of the decompression algorithms define N_EXPAND to be
   more than 1 by either editing this define or by adding a -DN_EXPAND=1000 or
   -DN_COMPRESS=1000 for the compression speed in the CmakeLists
   and looks at the time the unit test take for the different combinations.
*/
#ifndef N_EXPAND
#define N_EXPAND 1
#endif

#ifndef SUPPORT_SWAP
#define SUPPORT_SWAP false
#endif

// other defines:
//   must define TEST_x to define compressor/decompressor pair
//   OPENVPN_DEBUG_COMPRESS = 0|1|2

#include "test_common.hpp"

#include <openvpn/common/size.hpp>
#include <openvpn/common/exception.hpp>
#include <openvpn/common/file.hpp>
#include <openvpn/buffer/buffer.hpp>
#include <openvpn/buffer/bufstr.hpp>
#include <openvpn/compress/compress.hpp>
#include <openvpn/compress/lzoasym.hpp>
#include <openvpn/compress/lzoasym_impl.hpp>
#include <openvpn/error/error.hpp>
#include <openvpn/frame/frame.hpp>

using namespace openvpn;

Frame::Ptr frame_init(const size_t payload)
{
    const size_t headroom = 512;
    const size_t tailroom = 512;
    const size_t align_block = 16;
    const unsigned int buffer_flags = 0;

    Frame::Ptr frame(new Frame(Frame::Context(headroom, payload, tailroom, 0, align_block, buffer_flags)));
    frame->standardize_capacity(~0);
    return frame;
}

class MySessionStats : public SessionStats
{
  public:
    typedef RCPtr<MySessionStats> Ptr;

    MySessionStats()
    {
        std::memset(errors, 0, sizeof(errors));
    }

    void error(const size_t err_type, const std::string *text = NULL) override
    {
        if (err_type < Error::N_ERRORS)
            ++errors[err_type];
    }

    count_t get_error_count(const Error::Type type) const
    {
        if (type < Error::N_ERRORS)
            return errors[type];
        else
            return 0;
    }

  private:
    count_t errors[Error::N_ERRORS];
};

inline void verify_eq(const Buffer &b1, const Buffer &b2)
{
    ASSERT_EQ(b1, b2) << "decompressed data doesn't match original data";
}

void test(const std::string &filename,
          Compress &compressor,
          Compress &decompressor,
          const Frame &frame,
          const size_t block_size,
          const size_t n_compress,
          const size_t n_expand_per_compress,
          size_t &bytes,
          size_t &compress_bytes)
{
    BufferPtr source_data = read_binary(filename);
    for (size_t offset = 0; offset < source_data->size(); offset += block_size)
    {
        const size_t length = std::min(block_size, source_data->size() - offset);
        BufferAllocated data_seg;
        frame.prepare(Frame::DECRYPT_WORK, data_seg);
        data_seg.write(source_data->data_raw() + offset, length);
        for (size_t compress_iter = 0; compress_iter < n_compress; ++compress_iter)
        {
            BufferAllocated data1(data_seg);
            bytes += data1.size();
            compressor.compress(data1, true);
            compress_bytes += data1.size();
            if (n_expand_per_compress == 1)
            {
                decompressor.decompress(data1);
                verify_eq(data_seg, data1);
            }
            else
            {
                for (size_t decompress_iter = 0; decompress_iter < n_expand_per_compress; ++decompress_iter)
                {
                    BufferAllocated data2(data1);
                    decompressor.decompress(data2);
                    verify_eq(data_seg, data2);
                }
            }
        }
    }
}

void test_with_corpus(Compress &compressor,
                      Compress &decompressor,
                      const Frame &frame,
                      const size_t block_size,
                      const size_t n_compress,
                      const size_t n_expand_per_compress,
                      size_t &bytes,
                      size_t &compress_bytes)
{
    static const std::vector<std::string> filenames = {
        "comp-testdata/alice29.txt",
        "comp-testdata/asyoulik.txt",
        "comp-testdata/cp.html",
        "comp-testdata/fields.c",
        "comp-testdata/geo.protodata",
        "comp-testdata/grammar.lsp",
        "comp-testdata/house.jpg",
        "comp-testdata/html",
        "comp-testdata/html_x_4",
        "comp-testdata/kennedy.xls",
        "comp-testdata/kppkn.gtb",
        "comp-testdata/lcet10.txt",
        "comp-testdata/mapreduce-osdi-1.pdf",
        "comp-testdata/plrabn12.txt",
        "comp-testdata/ptt5",
        "comp-testdata/sum",
        "comp-testdata/urls.10K",
        "comp-testdata/xargs.1",
    };
    for (const auto &fn : filenames)
    {
        test(std::string(UNITTEST_SOURCE_DIR) + '/' + fn,
             compressor,
             decompressor,
             frame,
             block_size,
             n_compress,
             n_expand_per_compress,
             bytes,
             compress_bytes);
    }
}

enum class comppair
{
    lzo,
    lzoasym,
    snappy,
    lz4
};

void runTest(comppair alg, bool verbose = false)
{
    CompressContext::init_static();
    MySessionStats::Ptr stats(new MySessionStats);
    Frame::Ptr frame = frame_init(BLOCK_SIZE);


    Compress::Ptr compress;
    Compress::Ptr decompress;

    switch (alg)
    {
#if defined(HAVE_LZO)
    case comppair::lzoasym:
        compress.reset(new CompressLZO(frame, stats, SUPPORT_SWAP, false));
        decompress.reset(new CompressLZOAsym(frame, stats, SUPPORT_SWAP, false));
        break;

    case comppair::lzo:
        compress.reset(new CompressLZO(frame, stats, SUPPORT_SWAP, false));
        decompress = compress;
        break;

#endif
#if defined(HAVE_LZ4)
    case comppair::lz4:
        compress.reset(new CompressLZ4(frame, stats, false));
        decompress = compress;
        break;
#endif
#if defined(HAVE_SNAPPY)
    case comppair::snappy:
        compress.reset(new CompressSnappy(frame, stats, false));
        decompress = compress;
        break;
#endif
    default:
        ASSERT_TRUE(false) << "compressor/decompressor pair not supported";
    }
    size_t bytes = 0;
    size_t compress_bytes = 0;
    test_with_corpus(*compress, *decompress, *frame, BLOCK_SIZE, N_COMPRESS, N_EXPAND, bytes, compress_bytes);

    if (verbose)
        std::cout << "comp=" << compress->name() << '[' << N_COMPRESS << ']'
                  << " decomp=" << decompress->name() << '[' << N_EXPAND << ']'
                  << " blk=" << BLOCK_SIZE
                  << " bytes=" << bytes
                  << " comp-bytes=" << compress_bytes
                  << " comp-ratio=" << (bytes ? static_cast<float>(compress_bytes) / static_cast<float>(bytes) : 0.0)
                  << std::endl;
}

namespace unittests {
#if defined(HAVE_SNAPPY)
TEST(Compression, snappy)
{
    runTest(comppair::snappy);
}
#endif
#if defined(HAVE_LZO)
TEST(Compression, lzo)
{
    runTest(comppair::lzo);
}

TEST(Compression, lzoasym)
{
    runTest(comppair::lzoasym);
}
#endif
#if defined(HAVE_LZ4)
TEST(Compression, lz4)
{
    runTest(comppair::lz4);
}
#endif

namespace {
/**
 * @brief Runs the intrinsic LZO decompressor over @p bytes.
 * @details A vector built from a list or a range allocates exactly its size, so
 *          AddressSanitizer flags any read past the input.
 * @param bytes Compressed input.
 * @param output Receives the decompressed bytes.
 * @return The lzo_asym_impl status code.
 */
int lzoasym_decompress(const std::vector<unsigned char> &bytes, std::string &output)
{
    std::vector<unsigned char> out(32768);
    size_t out_len = out.size();
    const int status = lzo_asym_impl::lzo1x_decompress_safe(bytes.data(), bytes.size(), out.data(), &out_len);
    out.resize(out_len);
    output.assign(out.begin(), out.end());
    return status;
}

/**
 * @brief A hand-encoded LZO1X stream and the output it decodes to.
 */
struct LzoStream
{
    std::vector<unsigned char> code;
    std::string expected;

    /**
     * @brief Appends opcode bytes, which produce no output by themselves.
     * @param bytes Bytes to append to the stream.
     */
    void op(std::initializer_list<unsigned char> bytes)
    {
        code.insert(code.end(), bytes);
    }

    /**
     * @brief Appends literal bytes, which the decoder copies to the output unchanged.
     * @param bytes Bytes to append to both the stream and the expected output.
     */
    void literal(const std::string &bytes)
    {
        code.insert(code.end(), bytes.begin(), bytes.end());
        expected += bytes;
    }

    /**
     * @brief Records the output of the match encoded by the preceding op() call.
     * @param distance How far back in the output the copy starts.
     * @param length Number of bytes copied; may exceed @p distance.
     */
    void match(size_t distance, size_t length)
    {
        while (length-- > 0)
            expected += expected.at(expected.size() - distance);
    }
};

/**
 * @brief Builds streams that between them use every opcode the decoder handles.
 * @return The streams, each terminated by the end-of-stream marker.
 */
std::vector<LzoStream> lzoasym_streams()
{
    std::vector<LzoStream> streams(3);

    LzoStream &all = streams[0];
    // Literal run: 0x01 + 3 = 4 bytes.
    all.op({0x01});
    all.literal("abcd");
    // M2: length (0x41 >> 5) + 1 = 3, distance 1, then 0x41 & 3 = 1 literal.
    all.op({0x41, 0x00});
    all.match(1, 3);
    all.literal("e");
    // M1, allowed after 1 to 3 trailing literals: length 2, distance 1, then 2 literals.
    all.op({0x02, 0x00});
    all.match(1, 2);
    all.literal("fg");
    // M3 with a zero length field, so length bytes follow: each 0x00 adds 255 and
    // the final 0x01 ends the run. Length 31 + 70 * 255 + 1 + 2 = 17884, then the
    // 16-bit offset 0x0000 for distance 1.
    all.op({0x20});
    for (int i = 0; i < 70; ++i)
        all.op({0x00});
    all.op({0x01, 0x00, 0x00});
    all.match(1, 17884);
    // Literal run with a zero length field and one length byte: 15 + 1 + 3 = 19 bytes.
    all.op({0x00, 0x01});
    all.literal("ABCDEFGHIJKLMNOPQRS");
    // Short match, only allowed right after a literal run: length 3, distance
    // 2049 + (0x01 >> 2) + (0x00 << 2) = 2049, then 1 literal.
    all.op({0x01, 0x00});
    all.match(2049, 3);
    all.literal("x");
    // M4 with a zero length field and length byte 0x01: length 7 + 1 + 2 = 10,
    // distance 16384 + (0x0004 >> 2) = 16385.
    all.op({0x10, 0x01, 0x04, 0x00});
    all.match(16385, 10);
    // M3: length (0x21 & 31) + 2 = 3, distance 1 + (0x0004 >> 2) = 2.
    all.op({0x21, 0x04, 0x00});
    all.match(2, 3);
    // End of stream: an M4 with distance 16384.
    all.op({0x11, 0x00, 0x00});

    // A first byte above 17 is a literal run of that value - 17 = 4 bytes.
    LzoStream &leading_literal = streams[1];
    leading_literal.op({0x15});
    leading_literal.literal("abcd");
    leading_literal.op({0x11, 0x00, 0x00});

    // As above with a run of 18 - 17 = 1 byte, which takes the decoder's
    // separate path for leading runs shorter than 4.
    LzoStream &leading_short_literal = streams[2];
    leading_short_literal.op({0x12});
    leading_short_literal.literal("a");
    leading_short_literal.op({0x11, 0x00, 0x00});

    return streams;
}
} // namespace

TEST(Compression, LzoasymEveryPrefixOfValidStream)
{
    for (const auto &stream : lzoasym_streams())
    {
        std::string out;
        ASSERT_EQ(lzoasym_decompress(stream.code, out), lzo_asym_impl::LZOASYM_E_OK);
        ASSERT_EQ(out, stream.expected);

        for (size_t len = 0; len < stream.code.size(); ++len)
        {
            std::vector<unsigned char> prefix(len);
            std::copy_n(stream.code.begin(), len, prefix.begin());
            EXPECT_NE(lzoasym_decompress(prefix, out), lzo_asym_impl::LZOASYM_E_OK) << "prefix length " << len;
        }
    }
}

TEST(Compression, LzoasymTruncatedInput)
{
    // Each stream starts with a 4-byte literal run (0x01, or a leading 0x15) and
    // ends on a match opcode cut short inside its offset: a short match (0x05),
    // M2 (0x40) or M1 needs 1 offset byte, M3 (0x21) or M4 (0x11) needs 2.
    // 0x40 0x00 is a complete M2 match with no trailing literals.
    const std::vector<std::pair<const char *, std::vector<unsigned char>>> cases = {
        {"empty input", {}},
        {"short match after literal", {0x01, 'a', 'b', 'c', 'd', 0x05}},
        {"short match after leading literal", {0x15, 'a', 'b', 'c', 'd', 0x05}},
        {"M2 match after literal", {0x01, 'a', 'b', 'c', 'd', 0x40}},
        {"M3 match after literal", {0x01, 'a', 'b', 'c', 'd', 0x21, 0x00}},
        {"M4 match after literal", {0x01, 'a', 'b', 'c', 'd', 0x11, 0x00}},
        {"M3 match after match", {0x01, 'a', 'b', 'c', 'd', 0x40, 0x00, 0x21, 0x00}},
    };

    for (const auto &[name, bytes] : cases)
    {
        std::string out;
        EXPECT_EQ(lzoasym_decompress(bytes, out), lzo_asym_impl::LZOASYM_E_INPUT_OVERFLOW) << name;
    }
}

TEST(Compression, LzoasymPacket)
{
    MySessionStats::Ptr stats(new MySessionStats);
    CompressLZOAsym decompressor(frame_init(BLOCK_SIZE), stats, false, false);
    constexpr unsigned char lzo = CompressLZOAsym::LZO_COMPRESS;

    // The LZO op byte alone, and followed by a truncated stream from LzoasymTruncatedInput.
    const std::vector<std::pair<const char *, std::vector<unsigned char>>> bad = {
        {"op byte only", {lzo}},
        {"truncated short match", {lzo, 0x01, 'a', 'b', 'c', 'd', 0x05}},
    };
    for (const auto &[name, bytes] : bad)
    {
        BufferAllocated buf(bytes.data(), bytes.size(), 0);
        decompressor.decompress(buf);
        EXPECT_TRUE(buf.empty()) << name;
    }
    EXPECT_EQ(stats->get_error_count(Error::COMPRESS_ERROR), bad.size());

    // A 4-byte literal run, then the end-of-stream marker.
    const std::vector<unsigned char> good = {lzo, 0x01, 'a', 'b', 'c', 'd', 0x11, 0x00, 0x00};
    BufferAllocated buf(good.data(), good.size(), 0);
    decompressor.decompress(buf);
    EXPECT_EQ(buf_to_string(buf), "abcd");
    EXPECT_EQ(stats->get_error_count(Error::COMPRESS_ERROR), bad.size());
}
} // namespace unittests
