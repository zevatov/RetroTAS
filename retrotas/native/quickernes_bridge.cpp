// RetroTAS native C ABI wrapper around quickerNES::Emu (no Waterbox/FIFO overhead).

#include "core/core.hpp"
#include "core/emu.hpp"

#include <jaffarCommon/deserializers/contiguous.hpp>
#include <jaffarCommon/serializers/contiguous.hpp>
#include <metrohash128/metrohash128.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace
{

constexpr uint32_t kBatchRender = 1u << 0;
constexpr uint32_t kBatchFlatMap = 1u << 1;
constexpr uint32_t kBatchMaskApur = 1u << 2;
constexpr uint32_t kBatchMaskChrr = 1u << 3;
constexpr uint32_t kBatchMaskNtab = 1u << 4;
constexpr uint32_t kAllMaskBits = kBatchMaskApur | kBatchMaskChrr | kBatchMaskNtab;

constexpr uint8_t kOutDedupL1 = 1u << 0;
constexpr uint8_t kOutDedupL2 = 1u << 1;

constexpr uint8_t kExploreFrameLag = 1u << 0;
constexpr uint8_t kExploreFrameBadAccess = 1u << 1;

} // namespace

extern "C" {

struct RtTraceStep
{
  uint32_t frame;
  uint16_t pc;
  uint8_t opcode;
  uint8_t a;
  uint8_t x;
  uint8_t y;
  uint8_t sp;
  uint8_t p;
  uint32_t pad;
};
static_assert(sizeof(RtTraceStep) == 16, "RtTraceStep ABI size must be 16 bytes");

struct RtFrameTraceStep
{
  uint32_t frame;
  uint16_t pc;
  uint8_t raw_op;
  uint8_t raw_b1;
  uint8_t raw_b2;
  uint8_t a;
  uint8_t x;
  uint8_t y;
  uint8_t sp;      // true 6502 SP = (dest[3] - 1) & 0xFF
  uint8_t p_latch; // status latch inside runPaged (V|D|I)
  uint16_t flags;  // >0 when this instruction read $4016/$4017 (joypad read ordinal in frame)
};
static_assert(sizeof(RtFrameTraceStep) == 16, "RtFrameTraceStep ABI size must be 16 bytes");

struct RtPcWatchHit
{
  uint32_t frame;
  uint16_t pc;
  uint8_t opcode;
  uint8_t raw_b1;
  uint8_t raw_b2;
  uint8_t a;
  uint8_t x;
  uint8_t y;
  uint8_t sp;
  uint8_t p_latch;
  uint16_t pad;
  uint8_t ram_2kb[2048];
};
static_assert(sizeof(RtPcWatchHit) == 2064, "RtPcWatchHit ABI size must be 2064 bytes");

struct RtWatchSpec
{
  uint32_t domain_id; // 0=RAM, 1=OAM, 2=WRAM, 3=CIRAM, 4=PALRAM
  uint32_t address;
  uint8_t width;      // 1, 2, or 4
  uint8_t is_signed;  // 0 or 1
  uint16_t pad;
};
static_assert(sizeof(RtWatchSpec) == 12, "RtWatchSpec ABI size must be 12 bytes");

struct RtExploreSpec
{
  int32_t x_lo_addr;      // -1 if unused; 0..0x1FFF RAM or 0x6000..0x7FFF WRAM
  int32_t x_hi_addr;
  int32_t y_lo_addr;
  int32_t y_hi_addr;
  int32_t x_sub_addr;
  int32_t y_sub_addr;
  int32_t room_addrs[4];  // -1 if unused
  int32_t flag_addrs[4];  // -1 if unused
};
static_assert(sizeof(RtExploreSpec) == 56, "RtExploreSpec ABI size must be 56 bytes");

struct RtExploreFrame
{
  int32_t world_x;
  int32_t world_y;
  uint32_t room_packed;   // r0 | (r1 << 8) | (r2 << 16) | (r3 << 24)
  uint32_t ciram_sig;     // fast strided FNV-1a over 4 KB nametable_mem()
  uint16_t flags_hash;    // 16-bit FNV-1a over active flag_addrs
  uint8_t vis_sprites;    // hardware spr_mem() visible sprite count (y < 0xEF)
  uint8_t x_sub;
  uint8_t y_sub;
  uint8_t frame_flags;    // bit 0: lag, bit 1: bad_access
  uint16_t pc;            // end-of-frame CPU PC
};
static_assert(sizeof(RtExploreFrame) == 24, "RtExploreFrame ABI size must be 24 bytes");

struct RtExploreTrialOut
{
  uint64_t hash_hi;
  uint64_t hash_lo;
  int32_t max_abs_dx;
  int32_t max_abs_dy;
  uint16_t max_dx_frame;
  uint16_t max_dy_frame;
  uint16_t lag_frames;
  uint16_t end_pc;
  uint8_t dedup_flags;
  uint8_t bad_access;
  uint8_t state_saved;
  uint8_t pad;
};
static_assert(sizeof(RtExploreTrialOut) == 40, "RtExploreTrialOut ABI size must be 40 bytes");

struct RtQuickerNes
{
  quickerNES::Emu* emu = nullptr;
  std::vector<uint8_t> rom;
  std::vector<uint8_t> video_buf;
  size_t state_size = 0;
  uint64_t frames_executed = 0;
  bool flat_code_map = false;
  uint32_t state_mask_flags = 0u;
  char last_error[256] = {0};
};

} // extern "C"

namespace
{

// --- Run-trace thread-local state (lossless per-frame unique PCs + non-ROM + SP anomalies) ---
thread_local std::vector<RtTraceStep>* tl_trace_vec = nullptr;
thread_local uint32_t tl_trace_frame = 0;
thread_local size_t tl_trace_limit = 0;
thread_local bool tl_dedup_rom_per_frame = false;
thread_local uint64_t tl_frame_pc_seen[1024] = {0};

void rt_trace_trampoline(unsigned int* dest)
{
  if (!tl_trace_vec || tl_trace_vec->size() >= tl_trace_limit)
    return;
  const uint16_t pc = static_cast<uint16_t>(dest[4] & 0xFFFFu);
  const uint8_t sp_raw = static_cast<uint8_t>(dest[3] & 0xFFu);
  if (pc >= 0x8000u && tl_dedup_rom_per_frame)
  {
    const uint64_t bit = 1ULL << (pc & 63u);
    uint64_t& word = tl_frame_pc_seen[pc >> 6u];
    const bool sp_anomaly = (sp_raw > 0u && sp_raw < 0x40u);
    if ((word & bit) != 0ULL && !sp_anomaly)
      return;
    word |= bit;
  }
  RtTraceStep st;
  st.frame = tl_trace_frame;
  st.pc = pc;
  st.opcode = static_cast<uint8_t>(dest[6] & 0xFFu);
  st.a = static_cast<uint8_t>(dest[0] & 0xFFu);
  st.x = static_cast<uint8_t>(dest[1] & 0xFFu);
  st.y = static_cast<uint8_t>(dest[2] & 0xFFu);
  st.sp = sp_raw;
  st.p = static_cast<uint8_t>(dest[5] & 0xFFu);
  st.pad = 0u;
  tl_trace_vec->push_back(st);
}

// --- Lossless 64 KB PC-bitmap + watchpoint probe thread-local state ---
thread_local quickerNES::Emu* tl_probe_emu = nullptr;
thread_local uint64_t* tl_pc_bitmap = nullptr;
thread_local const uint64_t* tl_watch_bitmap = nullptr;
thread_local uint64_t tl_watch_fired_frame[1024] = {0};
thread_local RtPcWatchHit* tl_watch_hits = nullptr;
thread_local uint8_t* tl_watch_wram = nullptr;
thread_local size_t tl_watch_wram_stride = 0;
thread_local size_t tl_watch_max_hits = 0;
thread_local size_t tl_watch_hit_count = 0;
thread_local uint32_t tl_probe_frame = 0;

void rt_pc_probe_trampoline(unsigned int* dest)
{
  const uint16_t pc = static_cast<uint16_t>(dest[4] & 0xFFFFu);
  const uint64_t bit = 1ULL << (pc & 63u);
  const size_t word_idx = static_cast<size_t>(pc >> 6u);
  if (tl_pc_bitmap)
    tl_pc_bitmap[word_idx] |= bit;

  if (tl_watch_bitmap && (tl_watch_bitmap[word_idx] & bit) != 0ULL)
  {
    if ((tl_watch_fired_frame[word_idx] & bit) == 0ULL && tl_watch_hits && tl_watch_hit_count < tl_watch_max_hits)
    {
      tl_watch_fired_frame[word_idx] |= bit;
      RtPcWatchHit& hit = tl_watch_hits[tl_watch_hit_count];
      hit.frame = tl_probe_frame;
      hit.pc = pc;
      hit.opcode = static_cast<uint8_t>(dest[6] & 0xFFu);
      hit.raw_b1 = tl_probe_emu ? tl_probe_emu->peek_code(static_cast<uint16_t>(pc + 1u)) : 0u;
      hit.raw_b2 = tl_probe_emu ? tl_probe_emu->peek_code(static_cast<uint16_t>(pc + 2u)) : 0u;
      hit.a = static_cast<uint8_t>(dest[0] & 0xFFu);
      hit.x = static_cast<uint8_t>(dest[1] & 0xFFu);
      hit.y = static_cast<uint8_t>(dest[2] & 0xFFu);
      hit.sp = static_cast<uint8_t>((dest[3] - 1u) & 0xFFu);
      hit.p_latch = static_cast<uint8_t>(dest[5] & 0xFFu);
      hit.pad = 0u;
      if (tl_probe_emu && tl_probe_emu->get_low_mem())
        std::memcpy(hit.ram_2kb, tl_probe_emu->get_low_mem(), 0x800u);
      else
        std::memset(hit.ram_2kb, 0, 0x800u);

      if (tl_watch_wram && tl_watch_wram_stride > 0u && tl_probe_emu)
      {
        const uint8_t* hm = tl_probe_emu->high_mem();
        const size_t hm_sz = tl_probe_emu->get_high_mem_size();
        uint8_t* dst = tl_watch_wram + tl_watch_hit_count * tl_watch_wram_stride;
        if (hm && hm_sz > 0u)
        {
          const size_t n = std::min(hm_sz, tl_watch_wram_stride);
          std::memcpy(dst, hm, n);
          if (n < tl_watch_wram_stride)
            std::memset(dst + n, 0, tl_watch_wram_stride - n);
        }
        else
        {
          std::memset(dst, 0, tl_watch_wram_stride);
        }
      }
      tl_watch_hit_count++;
    }
  }
}

// --- Full sequential dynamic frame trace for Concolic Z3 v2 ---
thread_local quickerNES::Emu* tl_ft_emu = nullptr;
thread_local RtFrameTraceStep* tl_ft_out = nullptr;
thread_local size_t tl_ft_max = 0;
thread_local size_t tl_ft_count = 0;
thread_local uint32_t tl_ft_frame = 0;
thread_local int tl_ft_prev_joy_reads = 0;

void rt_frame_trace_trampoline(unsigned int* dest)
{
  if (!tl_ft_out || !tl_ft_emu)
    return;
  const int cur_joy = tl_ft_emu->get_joypad_read_count();
  if (cur_joy > tl_ft_prev_joy_reads)
  {
    if (tl_ft_count > 0u && tl_ft_count <= tl_ft_max)
      tl_ft_out[tl_ft_count - 1u].flags = static_cast<uint16_t>(cur_joy & 0xFFFF);
    tl_ft_prev_joy_reads = cur_joy;
  }
  if (tl_ft_count >= tl_ft_max)
    return;

  const uint16_t pc = static_cast<uint16_t>(dest[4] & 0xFFFFu);
  RtFrameTraceStep& st = tl_ft_out[tl_ft_count++];
  st.frame = tl_ft_frame;
  st.pc = pc;
  st.raw_op = static_cast<uint8_t>(dest[6] & 0xFFu);
  st.raw_b1 = tl_ft_emu->peek_code(static_cast<uint16_t>(pc + 1u));
  st.raw_b2 = tl_ft_emu->peek_code(static_cast<uint16_t>(pc + 2u));
  st.a = static_cast<uint8_t>(dest[0] & 0xFFu);
  st.x = static_cast<uint8_t>(dest[1] & 0xFFu);
  st.y = static_cast<uint8_t>(dest[2] & 0xFFu);
  st.sp = static_cast<uint8_t>((dest[3] - 1u) & 0xFFu);
  st.p_latch = static_cast<uint8_t>(dest[5] & 0xFFu);
  st.flags = 0u;
}

inline size_t compute_state_size(const quickerNES::Emu* emu)
{
  jaffarCommon::serializer::Contiguous s;
  emu->serializeState(s);
  return s.getOutputSize();
}

inline void set_error(RtQuickerNes* h, const char* msg)
{
  if (!h)
    return;
  if (!msg)
  {
    h->last_error[0] = '\0';
    return;
  }
  std::snprintf(h->last_error, sizeof(h->last_error), "%s", msg);
}

inline void apply_state_mask_flags(RtQuickerNes* h, uint32_t mask_flags)
{
  if (!h || !h->emu)
    return;
  const uint32_t bits = mask_flags & kAllMaskBits;
  if (h->state_mask_flags != bits)
  {
    if ((h->state_mask_flags & kBatchMaskApur) != (bits & kBatchMaskApur))
    {
      if (bits & kBatchMaskApur) h->emu->disableStateBlock("APUR");
      else h->emu->enableStateBlock("APUR");
    }
    if ((h->state_mask_flags & kBatchMaskChrr) != (bits & kBatchMaskChrr))
    {
      if (bits & kBatchMaskChrr) h->emu->disableStateBlock("CHRR");
      else h->emu->enableStateBlock("CHRR");
    }
    if ((h->state_mask_flags & kBatchMaskNtab) != (bits & kBatchMaskNtab))
    {
      if (bits & kBatchMaskNtab) h->emu->disableStateBlock("NTAB");
      else h->emu->enableStateBlock("NTAB");
    }
    h->state_mask_flags = bits;
    h->state_size = compute_state_size(h->emu);
  }
}

inline void get_domain_span(const quickerNES::Emu* emu, uint32_t domain_id, const uint8_t*& src, size_t& avail)
{
  src = nullptr;
  avail = 0u;
  switch (domain_id)
  {
  case 0u:
    src = emu->get_low_mem();
    avail = emu->get_low_mem_size();
    break;
  case 1u:
    src = emu->spr_mem();
    avail = emu->spr_mem_size();
    break;
  case 2u:
    src = emu->high_mem();
    avail = emu->get_high_mem_size();
    break;
  case 3u:
    src = emu->nametable_mem();
    avail = static_cast<size_t>(emu->nametable_size());
    break;
  case 4u:
    src = emu->pal_mem();
    avail = emu->pal_mem_size();
    break;
  case 5u:
    src = emu->chr_mem();
    avail = static_cast<size_t>(emu->chr_size());
    break;
  default:
    break;
  }
}

inline int64_t read_watch_value(const quickerNES::Emu* emu, const RtWatchSpec& w)
{
  const uint8_t* src = nullptr;
  size_t avail = 0u;
  get_domain_span(emu, w.domain_id, src, avail);
  if (!src || w.address >= avail)
    return 0;
  const size_t wbytes = (w.width == 2u) ? 2u : ((w.width == 4u) ? 4u : 1u);
  if (static_cast<size_t>(w.address) + wbytes > avail)
    return 0;
  uint32_t raw = 0u;
  for (size_t b = 0; b < wbytes; ++b)
    raw |= static_cast<uint32_t>(src[w.address + b]) << (b * 8u);
  if (w.is_signed)
  {
    if (wbytes == 1u)
      return static_cast<int8_t>(raw & 0xFFu);
    if (wbytes == 2u)
      return static_cast<int16_t>(raw & 0xFFFFu);
    return static_cast<int32_t>(raw);
  }
  return static_cast<int64_t>(raw);
}

inline int read_cpu_addr_byte(const quickerNES::Emu* emu, int32_t addr)
{
  if (addr < 0)
    return -1;
  if (addr < 0x2000)
  {
    const uint8_t* low = emu->get_low_mem();
    return low ? static_cast<int>(low[static_cast<uint32_t>(addr) & 0x7FFu]) : 0;
  }
  if (addr >= 0x6000 && addr < 0x8000)
  {
    const uint8_t* high = emu->high_mem();
    const size_t hsz = emu->get_high_mem_size();
    const size_t off = static_cast<size_t>(addr - 0x6000);
    return (high && off < hsz) ? static_cast<int>(high[off]) : 0;
  }
  return 0;
}

inline uint8_t count_visible_sprites(const quickerNES::Emu* emu)
{
  const uint8_t* spr = emu->spr_mem();
  const uint16_t sz = emu->spr_mem_size();
  if (!spr || sz < 4u)
    return 0u;
  uint8_t cnt = 0u;
  const size_t slots = std::min<size_t>(64u, static_cast<size_t>(sz) / 4u);
  for (size_t s = 0; s < slots; ++s)
  {
    if (spr[s * 4u] < 0xEFu)
      cnt++;
  }
  return cnt;
}

inline uint32_t compute_ciram_signature(const quickerNES::Emu* emu)
{
  const uint8_t* nt = emu->nametable_mem();
  const long sz = emu->nametable_size();
  if (!nt || sz < 1024)
    return 0u;
  uint32_t h = 2166136261u;
  const size_t limit = static_cast<size_t>(std::min<long>(sz, 4096));
  const size_t nt_count = limit / 1024u;
  // Mask out top 2 HUD rows (0..63), bottom 2 HUD rows (896..959), and attributes (960..1023)
  // in every 1 KB nametable. Sample 13 diagonal 4-byte columns across even playfield rows [2..27]
  // (<= 52 words total across 4 KB) to preserve >= 180k emu-fps hot-loop speed.
  for (size_t nt_idx = 0u; nt_idx < nt_count; ++nt_idx)
  {
    const size_t base = nt_idx * 1024u;
    for (size_t row = 0u; row < 26u; row += 2u)
    {
      const size_t off = base + 64u + (row * 32u) + (((row >> 1u) * 4u) & 28u);
      uint32_t word = 0u;
      std::memcpy(&word, nt + off, 4u);
      h ^= word;
      h *= 16777619u;
    }
  }
  return h;
}

inline void sample_explore_frame(
    const quickerNES::Emu* emu,
    const RtExploreSpec& spec,
    bool is_lag,
    bool is_bad,
    RtExploreFrame& out)
{
  const int x_lo = read_cpu_addr_byte(emu, spec.x_lo_addr);
  const int x_hi = read_cpu_addr_byte(emu, spec.x_hi_addr);
  const int y_lo = read_cpu_addr_byte(emu, spec.y_lo_addr);
  const int y_hi = read_cpu_addr_byte(emu, spec.y_hi_addr);
  const int x_sub = read_cpu_addr_byte(emu, spec.x_sub_addr);
  const int y_sub = read_cpu_addr_byte(emu, spec.y_sub_addr);

  out.world_x = (x_lo >= 0) ? (((x_hi >= 0 ? x_hi : 0) << 8) | x_lo) : 0;
  out.world_y = (y_lo >= 0) ? (((y_hi >= 0 ? y_hi : 0) << 8) | y_lo) : 0;

  uint32_t rpack = 0u;
  for (int i = 0; i < 4; ++i)
  {
    const int rb = read_cpu_addr_byte(emu, spec.room_addrs[i]);
    if (rb >= 0)
      rpack |= (static_cast<uint32_t>(rb & 0xFF) << (i * 8));
  }
  out.room_packed = rpack;

  uint32_t fh = 2166136261u;
  bool any_flag = false;
  for (int i = 0; i < 4; ++i)
  {
    const int fb = read_cpu_addr_byte(emu, spec.flag_addrs[i]);
    if (fb >= 0)
    {
      any_flag = true;
      fh ^= static_cast<uint32_t>(fb & 0xFF);
      fh *= 16777619u;
    }
  }
  out.flags_hash = any_flag ? static_cast<uint16_t>((fh ^ (fh >> 16)) & 0xFFFFu) : 0u;
  out.ciram_sig = compute_ciram_signature(emu);
  out.vis_sprites = count_visible_sprites(emu);
  out.x_sub = (x_sub >= 0) ? static_cast<uint8_t>(x_sub & 0xFF) : 0u;
  out.y_sub = (y_sub >= 0) ? static_cast<uint8_t>(y_sub & 0xFF) : 0u;
  out.frame_flags = (is_lag ? kExploreFrameLag : 0u) | (is_bad ? kExploreFrameBadAccess : 0u);

  unsigned int regs[6] = {0};
  emu->get_regs(regs);
  out.pc = static_cast<uint16_t>(regs[4] & 0xFFFFu);
}

inline void compute_metrohash(const RtQuickerNes* h, int include_phase, uint64_t out_hi_lo[2])
{
  MetroHash128 hasher;
  const uint8_t* low = h->emu->get_low_mem();
  if (low)
    hasher.Update(low, 0x800u);
  const size_t high_sz = h->emu->get_high_mem_size();
  const uint8_t* high = h->emu->high_mem();
  if (high && high_sz > 0u)
    hasher.Update(high, high_sz);
  const uint8_t* spr = h->emu->spr_mem();
  const uint16_t spr_sz = h->emu->spr_mem_size();
  if (spr && spr_sz > 0u)
    hasher.Update(spr, spr_sz);
  if (include_phase)
  {
    uint8_t phase[128];
    const size_t n = h->emu->getPhaseState(phase);
    if (n > 0 && n <= sizeof(phase))
      hasher.Update(phase, n);
  }
  uint8_t digest[16];
  hasher.Finalize(digest);
  uint64_t lo = 0, hi = 0;
  std::memcpy(&lo, digest, 8);
  std::memcpy(&hi, digest + 8, 8);
  out_hi_lo[0] = hi;
  out_hi_lo[1] = lo;
}

inline RtQuickerNes* create_instance(const uint8_t* rom_data, size_t rom_len)
{
  if (!rom_data || rom_len < 16)
    return nullptr;

  auto* h = new RtQuickerNes();
  h->rom.assign(rom_data, rom_data + rom_len);
  h->video_buf.assign(65536u + 4096u, 0u);

  void* raw_emu = std::calloc(1, sizeof(quickerNES::Emu));
  if (!raw_emu)
  {
    delete h;
    return nullptr;
  }
  h->emu = new (raw_emu) quickerNES::Emu();
  h->emu->set_pixels(h->video_buf.data(), 256 + 8);
  const char* err = h->emu->load_ines(h->rom.data(), static_cast<uint32_t>(h->rom.size()));
  if (err != nullptr)
  {
    set_error(h, err);
    h->emu->~Emu();
    std::free(raw_emu);
    h->emu = nullptr;
    delete h;
    return nullptr;
  }

  h->emu->set_sample_rate(44100);
  h->emu->set_equalizer(quickerNES::Emu::nes_eq);
  h->emu->setControllerType(quickerNES::Core::controllerType_t::joypad_t);
  h->emu->set_sprite_mode(quickerNES::Emu::sprites_visible);
  h->state_size = compute_state_size(h->emu);
  return h;
}

struct L2DedupTable
{
  static constexpr size_t kShards = 64;
  std::array<std::mutex, kShards> locks;
  std::array<std::unordered_set<uint64_t>, kShards> sets;

  bool insert_if_new(uint64_t digest)
  {
    const size_t shard = static_cast<size_t>(digest) & (kShards - 1);
    std::lock_guard<std::mutex> guard(locks[shard]);
    return sets[shard].insert(digest).second;
  }

  void clear()
  {
    for (size_t i = 0; i < kShards; ++i)
    {
      std::lock_guard<std::mutex> guard(locks[i]);
      sets[i].clear();
    }
  }
};

using PoolTaskFn = void (*)(void* ctx, size_t worker_id);

} // namespace

extern "C" {

struct RtQuickerNesPool
{
  std::vector<uint8_t> rom;
  std::vector<RtQuickerNes*> workers;
  std::unique_ptr<L2DedupTable> l2;
  std::mutex pool_mu;
  uint32_t state_mask_flags = 0u;

  // Persistent worker threadpool (workers[0] runs on caller thread; workers[1..W-1] on bg_threads)
  std::mutex job_mu;
  std::condition_variable cv_start;
  std::condition_variable cv_done;
  std::vector<std::thread> bg_threads;
  uint64_t job_epoch = 0u;
  size_t active_bg_workers = 0u;
  size_t expected_barrier = 0u;
  size_t finished_bg_workers = 0u;
  PoolTaskFn task_fn = nullptr;
  void* task_ctx = nullptr;
  bool stop_threads = false;
};

} // extern "C"

namespace
{

void pool_bg_worker_loop(RtQuickerNesPool* pool, size_t worker_id, uint64_t initial_epoch)
{
  uint64_t seen_epoch = initial_epoch;
  while (true)
  {
    PoolTaskFn fn = nullptr;
    void* ctx = nullptr;
    size_t active_limit = 0u;
    {
      std::unique_lock<std::mutex> lk(pool->job_mu);
      pool->cv_start.wait(lk, [&] {
        return pool->stop_threads || pool->job_epoch != seen_epoch;
      });
      if (pool->stop_threads)
        return;
      seen_epoch = pool->job_epoch;
      active_limit = pool->active_bg_workers;
      fn = pool->task_fn;
      ctx = pool->task_ctx;
    }

    if (worker_id <= active_limit && fn)
    {
      fn(ctx, worker_id);
    }

    {
      std::lock_guard<std::mutex> lk(pool->job_mu);
      pool->finished_bg_workers++;
      if (pool->finished_bg_workers == pool->expected_barrier)
        pool->cv_done.notify_one();
    }
  }
}

void dispatch_on_pool(RtQuickerNesPool* pool, size_t eff_workers, PoolTaskFn fn, void* ctx)
{
  if (eff_workers <= 1u || pool->bg_threads.empty())
  {
    fn(ctx, 0u);
    return;
  }
  const size_t bg_active = std::min<size_t>(pool->bg_threads.size(), eff_workers - 1u);
  {
    std::lock_guard<std::mutex> lk(pool->job_mu);
    pool->task_fn = fn;
    pool->task_ctx = ctx;
    pool->active_bg_workers = bg_active;
    pool->expected_barrier = pool->bg_threads.size();
    pool->finished_bg_workers = 0u;
    pool->job_epoch++;
  }
  pool->cv_start.notify_all();

  // Execute worker 0 directly on caller thread
  fn(ctx, 0u);

  {
    std::unique_lock<std::mutex> lk(pool->job_mu);
    pool->cv_done.wait(lk, [&] {
      return pool->finished_bg_workers == pool->expected_barrier;
    });
    pool->task_fn = nullptr;
    pool->task_ctx = nullptr;
  }
}

struct BatchJobCtx
{
  RtQuickerNesPool* pool = nullptr;
  const uint8_t* base_state = nullptr;
  size_t base_state_len = 0;
  const uint8_t* flat_inputs = nullptr;
  const uint32_t* trial_offsets = nullptr;
  const uint32_t* trial_lengths = nullptr;
  uint32_t n_trials = 0;
  const RtWatchSpec* watches = nullptr;
  uint32_t n_watches = 0;
  uint32_t flags = 0;
  uint32_t eff_mask = 0;
  int dedup_mode = 0;
  int each_frame = 0;
  uint32_t max_frames_per_trial = 0;
  size_t eff_workers = 1;
  uint8_t* out_ram_2kb = nullptr;
  int64_t* out_watch_final = nullptr;
  int64_t* out_watch_frames = nullptr;
  uint64_t* out_hashes_128 = nullptr;
  uint32_t* out_lag_counts = nullptr;
  uint8_t* out_bad_access = nullptr;
  uint32_t* out_regs_6 = nullptr;
  uint8_t* out_flags = nullptr;

  std::atomic<uint32_t> next_idx{0};
  std::atomic<uint64_t> total_frames{0};
  std::atomic<int> first_error{0};
};

void batch_worker_entry(void* raw_ctx, size_t worker_id)
{
  auto& job = *static_cast<BatchJobCtx*>(raw_ctx);
  RtQuickerNes* inst = job.pool->workers[worker_id];
  apply_state_mask_flags(inst, job.eff_mask);
  if (job.base_state_len != inst->state_size)
  {
    job.first_error.store(-4, std::memory_order_relaxed);
    return;
  }
  const bool render_on = (job.flags & kBatchRender) != 0;
  const bool flat_map = (job.flags & kBatchFlatMap) != 0;
  if (flat_map != inst->flat_code_map)
  {
    if (flat_map) inst->emu->useFlatCodeMap();
    else inst->emu->usePagedCodeMap();
    inst->flat_code_map = flat_map;
  }
  inst->emu->set_rendering(render_on);

  std::unordered_set<uint64_t> l1_seen;
  if (job.dedup_mode >= 1)
    l1_seen.reserve(std::max<size_t>(64, job.n_trials / std::max<size_t>(1, job.eff_workers) + 8));

  while (true)
  {
    const uint32_t t = job.next_idx.fetch_add(1u, std::memory_order_relaxed);
    if (t >= job.n_trials)
      break;
    {
      jaffarCommon::deserializer::Contiguous d(job.base_state, job.base_state_len);
      inst->emu->deserializeState(d);
      if (inst->flat_code_map)
        inst->emu->useFlatCodeMap();
    }

    const uint32_t off = job.trial_offsets[t];
    const uint32_t len = job.trial_lengths[t];
    uint32_t lag_cnt = 0;
    uint8_t bad_hit = 0;
    const size_t wf_stride = static_cast<size_t>(job.max_frames_per_trial) * static_cast<size_t>(job.n_watches);

    for (uint32_t f = 0; f < len; ++f)
    {
      const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(job.flat_inputs[off + f]);
      if (render_on)
        inst->emu->emulate_frame(j1, 0u, 0u, 0u);
      else
        inst->emu->emulate_skip_frame(j1, 0u, 0u, 0u);
      if (inst->emu->get_joypad_read_count() == 0)
        lag_cnt++;
#ifdef _QUICKERNES_DETECT_BAD_ACCESS
      if (uint8_t* ba = inst->emu->get_bad_access_ptr())
      {
        if (*ba != 0)
          bad_hit = 1;
      }
#endif
      if (job.each_frame && job.out_watch_frames && job.watches && job.n_watches > 0 && f < job.max_frames_per_trial)
      {
        int64_t* dst = job.out_watch_frames + static_cast<size_t>(t) * wf_stride + static_cast<size_t>(f) * job.n_watches;
        for (uint32_t wi = 0; wi < job.n_watches; ++wi)
          dst[wi] = read_watch_value(inst->emu, job.watches[wi]);
      }
    }
    job.total_frames.fetch_add(len, std::memory_order_relaxed);

    if (job.out_watch_final && job.watches && job.n_watches > 0)
    {
      int64_t* dst = job.out_watch_final + static_cast<size_t>(t) * job.n_watches;
      for (uint32_t wi = 0; wi < job.n_watches; ++wi)
        dst[wi] = read_watch_value(inst->emu, job.watches[wi]);
    }
    if (job.out_ram_2kb)
      std::memcpy(job.out_ram_2kb + static_cast<size_t>(t) * 0x800u, inst->emu->get_low_mem(), 0x800u);
    if (job.out_lag_counts)
      job.out_lag_counts[t] = lag_cnt;
    if (job.out_bad_access)
      job.out_bad_access[t] = bad_hit;
    if (job.out_regs_6)
    {
      unsigned int regs[6] = {0};
      inst->emu->get_regs(regs);
      for (int r = 0; r < 6; ++r)
        job.out_regs_6[static_cast<size_t>(t) * 6u + static_cast<size_t>(r)] = static_cast<uint32_t>(regs[r]);
    }

    uint64_t hi_lo[2] = {0, 0};
    uint8_t dflag = 0;
    if (job.out_hashes_128 || job.dedup_mode > 0)
    {
      compute_metrohash(inst, 1, hi_lo);
      if (job.out_hashes_128)
      {
        job.out_hashes_128[static_cast<size_t>(t) * 2u] = hi_lo[0];
        job.out_hashes_128[static_cast<size_t>(t) * 2u + 1u] = hi_lo[1];
      }
      const uint64_t fold = hi_lo[0] ^ (hi_lo[1] * 0x9E3779B97F4A7C15ULL);
      if (job.dedup_mode >= 1)
      {
        if (!l1_seen.insert(fold).second)
          dflag |= kOutDedupL1;
        else if (job.dedup_mode >= 2 && job.pool->l2 && !job.pool->l2->insert_if_new(fold))
          dflag |= kOutDedupL2;
      }
    }
    if (job.out_flags)
      job.out_flags[t] = dflag;
  }
}

struct ExploreJobCtx
{
  RtQuickerNesPool* pool = nullptr;
  const uint8_t* base_states = nullptr;
  uint32_t n_base_states = 0;
  size_t state_stride = 0;
  const uint32_t* trial_state_indices = nullptr;
  const uint8_t* flat_inputs = nullptr;
  const uint32_t* trial_offsets = nullptr;
  const uint32_t* trial_lengths = nullptr;
  uint32_t n_trials = 0;
  RtExploreSpec spec{};
  uint32_t flags = 0;
  uint32_t eff_mask = 0;
  int dedup_mode = 2;
  uint32_t max_horizon = 0;
  int save_unique_states = 1;
  size_t eff_workers = 1;
  RtExploreFrame* out_frames = nullptr;
  RtExploreTrialOut* out_trials = nullptr;
  uint8_t* out_ram_2kb = nullptr;
  uint8_t* out_end_states = nullptr;

  std::atomic<uint32_t> next_idx{0};
  std::atomic<uint64_t> total_frames{0};
  std::atomic<int> first_error{0};
};

void explore_worker_entry(void* raw_ctx, size_t worker_id)
{
  auto& job = *static_cast<ExploreJobCtx*>(raw_ctx);
  RtQuickerNes* inst = job.pool->workers[worker_id];
  apply_state_mask_flags(inst, job.eff_mask);
  if (job.state_stride != inst->state_size)
  {
    job.first_error.store(-4, std::memory_order_relaxed);
    return;
  }
  const bool flat_map = (job.flags & kBatchFlatMap) != 0;
  if (flat_map != inst->flat_code_map)
  {
    if (flat_map) inst->emu->useFlatCodeMap();
    else inst->emu->usePagedCodeMap();
    inst->flat_code_map = flat_map;
  }
  inst->emu->set_rendering(false);

  std::unordered_set<uint64_t> l1_seen;
  if (job.dedup_mode >= 1)
    l1_seen.reserve(std::max<size_t>(64, job.n_trials / std::max<size_t>(1, job.eff_workers) + 8));

  while (true)
  {
    const uint32_t t = job.next_idx.fetch_add(1u, std::memory_order_relaxed);
    if (t >= job.n_trials)
      break;
    const uint32_t st_idx = job.trial_state_indices ? job.trial_state_indices[t] : 0u;
    if (st_idx >= job.n_base_states)
    {
      job.first_error.store(-5, std::memory_order_relaxed);
      return;
    }
    const uint8_t* src_state = job.base_states + static_cast<size_t>(st_idx) * job.state_stride;
    {
      jaffarCommon::deserializer::Contiguous d(src_state, job.state_stride);
      inst->emu->deserializeState(d);
      if (inst->flat_code_map)
        inst->emu->useFlatCodeMap();
    }

    RtExploreFrame prev_f{};
    sample_explore_frame(inst->emu, job.spec, false, false, prev_f);

    const uint32_t off = job.trial_offsets[t];
    const uint32_t len = job.trial_lengths[t];
    uint32_t lag_cnt = 0u;
    uint8_t bad_any = 0u;
    int32_t max_abs_dx = 0;
    int32_t max_abs_dy = 0;
    uint16_t max_dx_f = 0u;
    uint16_t max_dy_f = 0u;

    for (uint32_t f = 0; f < len; ++f)
    {
      const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(job.flat_inputs[off + f]);
      inst->emu->emulate_skip_frame(j1, 0u, 0u, 0u);
      const bool is_lag = (inst->emu->get_joypad_read_count() == 0);
      if (is_lag)
        lag_cnt++;
      bool is_bad = false;
#ifdef _QUICKERNES_DETECT_BAD_ACCESS
      if (uint8_t* ba = inst->emu->get_bad_access_ptr())
      {
        if (*ba != 0)
        {
          is_bad = true;
          bad_any = 1u;
        }
      }
#endif
      RtExploreFrame cur_f{};
      sample_explore_frame(inst->emu, job.spec, is_lag, is_bad, cur_f);

      if (cur_f.room_packed == prev_f.room_packed)
      {
        const int32_t dx = std::abs(cur_f.world_x - prev_f.world_x);
        const int32_t dy = std::abs(cur_f.world_y - prev_f.world_y);
        if (dx > max_abs_dx)
        {
          max_abs_dx = dx;
          max_dx_f = static_cast<uint16_t>(f);
        }
        if (dy > max_abs_dy)
        {
          max_abs_dy = dy;
          max_dy_f = static_cast<uint16_t>(f);
        }
      }
      if (job.out_frames && f < job.max_horizon)
      {
        job.out_frames[static_cast<size_t>(t) * job.max_horizon + f] = cur_f;
      }
      prev_f = cur_f;
    }
    job.total_frames.fetch_add(len, std::memory_order_relaxed);

    uint64_t hi_lo[2] = {0, 0};
    compute_metrohash(inst, 1, hi_lo);
    uint8_t dflag = 0u;
    if (job.dedup_mode >= 1)
    {
      const uint64_t fold = hi_lo[0] ^ (hi_lo[1] * 0x9E3779B97F4A7C15ULL);
      if (!l1_seen.insert(fold).second)
        dflag |= kOutDedupL1;
      else if (job.dedup_mode >= 2 && job.pool->l2 && !job.pool->l2->insert_if_new(fold))
        dflag |= kOutDedupL2;
    }

    uint8_t saved = 0u;
    if (job.out_end_states && job.save_unique_states && (dflag == 0u || bad_any != 0u))
    {
      uint8_t* dst_st = job.out_end_states + static_cast<size_t>(t) * job.state_stride;
      jaffarCommon::serializer::Contiguous s(dst_st, job.state_stride);
      inst->emu->serializeState(s);
      saved = 1u;
    }
    if (job.out_ram_2kb)
      std::memcpy(job.out_ram_2kb + static_cast<size_t>(t) * 0x800u, inst->emu->get_low_mem(), 0x800u);

    if (job.out_trials)
    {
      RtExploreTrialOut& tr = job.out_trials[t];
      tr.hash_hi = hi_lo[0];
      tr.hash_lo = hi_lo[1];
      tr.max_abs_dx = max_abs_dx;
      tr.max_abs_dy = max_abs_dy;
      tr.max_dx_frame = max_dx_f;
      tr.max_dy_frame = max_dy_f;
      tr.lag_frames = static_cast<uint16_t>(std::min<uint32_t>(lag_cnt, 0xFFFFu));
      tr.end_pc = prev_f.pc;
      tr.dedup_flags = dflag;
      tr.bad_access = bad_any;
      tr.state_saved = saved;
      tr.pad = 0u;
    }
  }
}

struct SaveStatesJobCtx
{
  RtQuickerNesPool* pool = nullptr;
  const uint8_t* base_states = nullptr;
  uint32_t n_base_states = 0;
  size_t state_stride = 0;
  const uint32_t* req_state_indices = nullptr;
  const uint8_t* flat_inputs = nullptr;
  const uint32_t* req_offsets = nullptr;
  const uint32_t* req_lengths = nullptr;
  uint32_t n_reqs = 0;
  uint32_t flags = 0;
  uint32_t eff_mask = 0;
  uint8_t* out_states = nullptr;
  uint8_t* out_ram_2kb = nullptr;
  uint64_t* out_hashes_128 = nullptr;

  std::atomic<uint32_t> next_idx{0};
  std::atomic<int> first_error{0};
};

void save_states_worker_entry(void* raw_ctx, size_t worker_id)
{
  auto& job = *static_cast<SaveStatesJobCtx*>(raw_ctx);
  RtQuickerNes* inst = job.pool->workers[worker_id];
  apply_state_mask_flags(inst, job.eff_mask);
  if (job.state_stride != inst->state_size)
  {
    job.first_error.store(-4, std::memory_order_relaxed);
    return;
  }
  const bool flat_map = (job.flags & kBatchFlatMap) != 0;
  if (flat_map != inst->flat_code_map)
  {
    if (flat_map) inst->emu->useFlatCodeMap();
    else inst->emu->usePagedCodeMap();
    inst->flat_code_map = flat_map;
  }
  inst->emu->set_rendering(false);

  while (true)
  {
    const uint32_t r = job.next_idx.fetch_add(1u, std::memory_order_relaxed);
    if (r >= job.n_reqs)
      break;
    const uint32_t st_idx = job.req_state_indices[r];
    if (st_idx >= job.n_base_states)
    {
      job.first_error.store(-5, std::memory_order_relaxed);
      return;
    }
    const uint8_t* src_state = job.base_states + static_cast<size_t>(st_idx) * job.state_stride;
    {
      jaffarCommon::deserializer::Contiguous d(src_state, job.state_stride);
      inst->emu->deserializeState(d);
      if (inst->flat_code_map)
        inst->emu->useFlatCodeMap();
    }
    const uint32_t off = job.req_offsets[r];
    const uint32_t len = job.req_lengths[r];
    for (uint32_t f = 0; f < len; ++f)
    {
      const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(job.flat_inputs[off + f]);
      inst->emu->emulate_skip_frame(j1, 0u, 0u, 0u);
    }
    if (job.out_states)
    {
      uint8_t* dst = job.out_states + static_cast<size_t>(r) * job.state_stride;
      jaffarCommon::serializer::Contiguous s(dst, job.state_stride);
      inst->emu->serializeState(s);
    }
    if (job.out_ram_2kb)
      std::memcpy(job.out_ram_2kb + static_cast<size_t>(r) * 0x800u, inst->emu->get_low_mem(), 0x800u);
    if (job.out_hashes_128)
    {
      uint64_t hi_lo[2] = {0, 0};
      compute_metrohash(inst, 0, hi_lo);
      job.out_hashes_128[static_cast<size_t>(r) * 2u] = hi_lo[0];
      job.out_hashes_128[static_cast<size_t>(r) * 2u + 1u] = hi_lo[1];
    }
  }
}

} // namespace

extern "C" {

RtQuickerNes* rt_qn_create(const uint8_t* rom_data, size_t rom_len)
{
  return create_instance(rom_data, rom_len);
}

void rt_qn_destroy(RtQuickerNes* h)
{
  if (!h)
    return;
  if (h->emu)
  {
    h->emu->set_tracecb(nullptr);
    h->emu->~Emu();
    std::free(h->emu);
    h->emu = nullptr;
  }
  delete h;
}

const char* rt_qn_last_error(const RtQuickerNes* h)
{
  return h ? h->last_error : "null handle";
}

int rt_qn_reset(RtQuickerNes* h)
{
  if (!h || !h->emu)
    return -1;
  h->emu->reset(true, true);
  if (h->flat_code_map)
    h->emu->useFlatCodeMap();
  return 0;
}

int rt_qn_set_flat_code_map(RtQuickerNes* h, int enabled)
{
  if (!h || !h->emu)
    return -1;
  if (enabled)
  {
    h->emu->useFlatCodeMap();
    h->flat_code_map = true;
  }
  else
  {
    h->emu->usePagedCodeMap();
    h->flat_code_map = false;
  }
  return 0;
}

int rt_qn_set_state_mask(RtQuickerNes* h, const char* block_name, int enabled)
{
  if (!h || !h->emu || !block_name)
    return -1;
  try
  {
    const std::string blk(block_name);
    if (blk != "APUR" && blk != "CHRR" && blk != "NTAB")
    {
      set_error(h, "unsupported state block name");
      return -2;
    }
    uint32_t next_flags = h->state_mask_flags;
    if (blk == "APUR")
      next_flags = enabled ? (next_flags & ~kBatchMaskApur) : (next_flags | kBatchMaskApur);
    else if (blk == "CHRR")
      next_flags = enabled ? (next_flags & ~kBatchMaskChrr) : (next_flags | kBatchMaskChrr);
    else if (blk == "NTAB")
      next_flags = enabled ? (next_flags & ~kBatchMaskNtab) : (next_flags | kBatchMaskNtab);
    apply_state_mask_flags(h, next_flags);
    return 0;
  }
  catch (...)
  {
    set_error(h, "invalid state block name");
    return -2;
  }
}

int rt_qn_set_state_mask_flags(RtQuickerNes* h, uint32_t mask_flags)
{
  if (!h || !h->emu)
    return -1;
  apply_state_mask_flags(h, mask_flags);
  return static_cast<int>(h->state_size);
}

uint32_t rt_qn_get_state_mask_flags(const RtQuickerNes* h)
{
  return h ? h->state_mask_flags : 0u;
}

int rt_qn_convert_state(
    RtQuickerNes* h,
    const uint8_t* in_buf,
    size_t in_len,
    uint32_t in_mask_flags,
    uint32_t out_mask_flags,
    uint8_t* out_buf,
    size_t out_cap)
{
  if (!h || !h->emu || !in_buf || !out_buf)
    return -1;
  const uint32_t prev_mask = h->state_mask_flags;
  apply_state_mask_flags(h, in_mask_flags);
  if (in_len != h->state_size)
  {
    apply_state_mask_flags(h, prev_mask);
    return -4;
  }
  try
  {
    jaffarCommon::deserializer::Contiguous d(in_buf, in_len);
    h->emu->deserializeState(d);
    if (h->flat_code_map)
      h->emu->useFlatCodeMap();
    apply_state_mask_flags(h, out_mask_flags);
    if (out_cap < h->state_size)
    {
      apply_state_mask_flags(h, prev_mask);
      return -2;
    }
    jaffarCommon::serializer::Contiguous s(out_buf, out_cap);
    h->emu->serializeState(s);
    const int written = static_cast<int>(s.getOutputSize());
    apply_state_mask_flags(h, prev_mask);
    return written;
  }
  catch (...)
  {
    apply_state_mask_flags(h, prev_mask);
    set_error(h, "convert_state failed");
    return -3;
  }
}

size_t rt_qn_state_size(const RtQuickerNes* h)
{
  return (h && h->emu) ? h->state_size : 0u;
}

int rt_qn_save_state(RtQuickerNes* h, uint8_t* out_buf, size_t buf_len)
{
  if (!h || !h->emu || !out_buf)
    return -1;
  if (buf_len < h->state_size)
    return -2;
  try
  {
    jaffarCommon::serializer::Contiguous s(out_buf, buf_len);
    h->emu->serializeState(s);
    return static_cast<int>(s.getOutputSize());
  }
  catch (...)
  {
    set_error(h, "serializeState failed");
    return -3;
  }
}

int rt_qn_load_state(RtQuickerNes* h, const uint8_t* in_buf, size_t buf_len)
{
  if (!h || !h->emu || !in_buf)
    return -1;
  if (buf_len != h->state_size)
    return -4;
  try
  {
    jaffarCommon::deserializer::Contiguous d(in_buf, buf_len);
    h->emu->deserializeState(d);
    if (h->flat_code_map)
      h->emu->useFlatCodeMap();
    return 0;
  }
  catch (...)
  {
    set_error(h, "deserializeState failed");
    return -2;
  }
}

int rt_qn_step(RtQuickerNes* h, uint8_t pad1, uint8_t pad2, int render_on)
{
  if (!h || !h->emu)
    return -1;
  const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(pad1);
  const uint32_t j2 = (pad2 != 0u) ? (0xFFFFFF00u | static_cast<uint32_t>(pad2)) : 0u;
  if (render_on)
  {
    h->emu->set_rendering(true);
    h->emu->emulate_frame(j1, j2, 0u, 0u);
  }
  else
  {
    h->emu->set_rendering(false);
    h->emu->emulate_skip_frame(j1, j2, 0u, 0u);
  }
  h->frames_executed++;
  return 0;
}

int rt_qn_step_watches(
    RtQuickerNes* h,
    uint8_t pad1,
    const RtWatchSpec* watches,
    uint32_t n_watches,
    int64_t* out_values)
{
  if (!h || !h->emu)
    return -1;
  const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(pad1);
  h->emu->set_rendering(false);
  h->emu->emulate_skip_frame(j1, 0u, 0u, 0u);
  h->frames_executed++;

  if (watches && out_values && n_watches > 0u)
  {
    for (uint32_t wi = 0; wi < n_watches; ++wi)
      out_values[wi] = read_watch_value(h->emu, watches[wi]);
  }
  const uint32_t jreads = static_cast<uint32_t>(std::max(0, h->emu->get_joypad_read_count())) & 0xFFFFu;
  uint32_t bad = 0u;
#ifdef _QUICKERNES_DETECT_BAD_ACCESS
  if (uint8_t* ba = h->emu->get_bad_access_ptr())
    bad = (*ba != 0u) ? 1u : 0u;
#endif
  return static_cast<int>(jreads | (bad << 24));
}

int rt_qn_step_many(RtQuickerNes* h, const uint8_t* pads1, size_t n_frames, int render_on)
{
  if (!h || !h->emu)
    return -1;
  if (n_frames == 0)
    return 0;
  if (!pads1)
    return -2;

  h->emu->set_rendering(render_on != 0);
  if (render_on)
  {
    for (size_t i = 0; i < n_frames; ++i)
    {
      const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(pads1[i]);
      h->emu->emulate_frame(j1, 0u, 0u, 0u);
    }
  }
  else
  {
    for (size_t i = 0; i < n_frames; ++i)
    {
      const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(pads1[i]);
      h->emu->emulate_skip_frame(j1, 0u, 0u, 0u);
    }
  }
  h->frames_executed += n_frames;
  return static_cast<int>(n_frames);
}

int rt_qn_run_trace(
    RtQuickerNes* h,
    const uint8_t* pads1,
    size_t n_frames,
    size_t trace_frames,
    uint8_t* out_ram_per_frame,
    size_t ram_stride,
    RtTraceStep* out_steps,
    size_t max_steps,
    size_t* out_step_count)
{
  if (!h || !h->emu)
    return -1;
  if (out_step_count)
    *out_step_count = 0u;
  if (n_frames > 0 && !pads1)
    return -2;

  std::vector<RtTraceStep> steps;
  const bool want_trace = (out_steps != nullptr && max_steps > 0 && trace_frames > 0);
  const size_t rom_trace_frames = std::min(n_frames, trace_frames);
  if (want_trace)
  {
    steps.reserve(std::min<size_t>(max_steps, 65536u));
    tl_trace_vec = &steps;
    tl_trace_limit = max_steps;
    tl_dedup_rom_per_frame = (rom_trace_frames > 2u);
    h->emu->usePagedCodeMap();
    h->emu->set_tracecb(&rt_trace_trampoline);
  }

  h->emu->set_rendering(false);
  uint32_t lag_frames = 0;
  uint8_t bad_any = 0;

  for (size_t i = 0; i < n_frames; ++i)
  {
    if (want_trace)
    {
      if (i >= rom_trace_frames)
      {
        if (tl_trace_vec != nullptr)
        {
          h->emu->set_tracecb(nullptr);
          tl_trace_vec = nullptr;
          if (h->flat_code_map)
            h->emu->useFlatCodeMap();
        }
      }
      else if (tl_dedup_rom_per_frame)
      {
        std::memset(tl_frame_pc_seen, 0, sizeof(tl_frame_pc_seen));
      }
    }
    tl_trace_frame = static_cast<uint32_t>(i);
    const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(pads1[i]);
    h->emu->emulate_skip_frame(j1, 0u, 0u, 0u);
    h->frames_executed++;

    if (h->emu->get_joypad_read_count() == 0)
      lag_frames++;
#ifdef _QUICKERNES_DETECT_BAD_ACCESS
    if (uint8_t* ba = h->emu->get_bad_access_ptr())
    {
      if (*ba != 0)
        bad_any = 1;
    }
#endif
    if (out_ram_per_frame && ram_stride >= 0x800u)
    {
      std::memcpy(out_ram_per_frame + i * ram_stride, h->emu->get_low_mem(), 0x800u);
    }
  }

  if (want_trace)
  {
    h->emu->set_tracecb(nullptr);
    tl_trace_vec = nullptr;
    if (h->flat_code_map)
      h->emu->useFlatCodeMap();
    const size_t copied = std::min(steps.size(), max_steps);
    if (copied > 0)
      std::memcpy(out_steps, steps.data(), copied * sizeof(RtTraceStep));
    if (out_step_count)
      *out_step_count = copied;
  }

  return static_cast<int>((lag_frames & 0xFFFFu) | (static_cast<uint32_t>(bad_any) << 24));
}

int rt_qn_run_pc_probe(
    RtQuickerNes* h,
    const uint8_t* pads1,
    size_t n_frames,
    uint64_t out_pc_bitmap[1024],
    const uint16_t* watch_pcs,
    size_t n_watch_pcs,
    RtPcWatchHit* out_hits,
    uint8_t* out_hit_wram,
    size_t hit_wram_stride,
    size_t max_hits,
    size_t* out_hit_count)
{
  if (!h || !h->emu || !out_pc_bitmap)
    return -1;
  if (out_hit_count)
    *out_hit_count = 0u;
  if (n_frames > 0 && !pads1)
    return -2;

  std::memset(out_pc_bitmap, 0, 1024u * sizeof(uint64_t));
  uint64_t watch_bmap[1024] = {0};
  const bool has_watches = (watch_pcs != nullptr && n_watch_pcs > 0u && out_hits != nullptr && max_hits > 0u);
  if (has_watches)
  {
    for (size_t i = 0; i < n_watch_pcs; ++i)
    {
      const uint16_t wpc = watch_pcs[i];
      watch_bmap[wpc >> 6u] |= (1ULL << (wpc & 63u));
    }
  }

  tl_probe_emu = h->emu;
  tl_pc_bitmap = out_pc_bitmap;
  tl_watch_bitmap = has_watches ? watch_bmap : nullptr;
  tl_watch_hits = has_watches ? out_hits : nullptr;
  tl_watch_wram = has_watches ? out_hit_wram : nullptr;
  tl_watch_wram_stride = has_watches ? hit_wram_stride : 0u;
  tl_watch_max_hits = has_watches ? max_hits : 0u;
  tl_watch_hit_count = 0u;

  h->emu->usePagedCodeMap();
  h->emu->set_tracecb(&rt_pc_probe_trampoline);
  h->emu->set_rendering(false);

  uint32_t lag_frames = 0u;
  uint8_t bad_any = 0u;
  for (size_t i = 0; i < n_frames; ++i)
  {
    tl_probe_frame = static_cast<uint32_t>(i);
    if (has_watches)
      std::memset(tl_watch_fired_frame, 0, sizeof(tl_watch_fired_frame));
    const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(pads1[i]);
    h->emu->emulate_skip_frame(j1, 0u, 0u, 0u);
    h->frames_executed++;

    if (h->emu->get_joypad_read_count() == 0)
      lag_frames++;
#ifdef _QUICKERNES_DETECT_BAD_ACCESS
    if (uint8_t* ba = h->emu->get_bad_access_ptr())
    {
      if (*ba != 0)
        bad_any = 1u;
    }
#endif
  }

  h->emu->set_tracecb(nullptr);
  if (h->flat_code_map)
    h->emu->useFlatCodeMap();
  if (out_hit_count)
    *out_hit_count = tl_watch_hit_count;

  tl_probe_emu = nullptr;
  tl_pc_bitmap = nullptr;
  tl_watch_bitmap = nullptr;
  tl_watch_hits = nullptr;
  tl_watch_wram = nullptr;
  tl_watch_wram_stride = 0u;

  return static_cast<int>((lag_frames & 0xFFFFu) | (static_cast<uint32_t>(bad_any) << 24));
}

int rt_qn_capture_frame_trace(
    RtQuickerNes* h,
    const uint8_t* pads1,
    size_t n_frames,
    uint32_t out_init_regs6[6],
    uint8_t* out_init_ram_2kb,
    uint8_t* out_init_wram,
    size_t wram_cap,
    RtFrameTraceStep* out_steps,
    size_t max_steps,
    size_t* out_step_count)
{
  if (!h || !h->emu || !out_steps || max_steps == 0u)
    return -1;
  if (out_step_count)
    *out_step_count = 0u;
  if (n_frames > 0 && !pads1)
    return -2;

  if (out_init_regs6)
  {
    unsigned int r6[6] = {0};
    h->emu->get_regs(r6);
    for (int i = 0; i < 6; ++i)
      out_init_regs6[i] = static_cast<uint32_t>(r6[i]);
  }
  if (out_init_ram_2kb)
    std::memcpy(out_init_ram_2kb, h->emu->get_low_mem(), 0x800u);
  if (out_init_wram && wram_cap > 0u)
  {
    const uint8_t* hm = h->emu->high_mem();
    const size_t hsz = h->emu->get_high_mem_size();
    if (hm && hsz > 0u)
    {
      const size_t n = std::min(hsz, wram_cap);
      std::memcpy(out_init_wram, hm, n);
      if (n < wram_cap)
        std::memset(out_init_wram + n, 0, wram_cap - n);
    }
    else
    {
      std::memset(out_init_wram, 0, wram_cap);
    }
  }

  tl_ft_emu = h->emu;
  tl_ft_out = out_steps;
  tl_ft_max = max_steps;
  tl_ft_count = 0u;
  tl_ft_prev_joy_reads = 0;

  h->emu->usePagedCodeMap();
  h->emu->set_tracecb(&rt_frame_trace_trampoline);
  h->emu->set_rendering(false);

  uint32_t lag_frames = 0u;
  uint8_t bad_any = 0u;
  for (size_t i = 0; i < n_frames; ++i)
  {
    tl_ft_frame = static_cast<uint32_t>(i);
    tl_ft_prev_joy_reads = 0;
    const uint32_t j1 = 0xFFFFFF00u | static_cast<uint32_t>(pads1[i]);
    h->emu->emulate_skip_frame(j1, 0u, 0u, 0u);
    h->frames_executed++;

    const int end_joy = h->emu->get_joypad_read_count();
    if (end_joy > tl_ft_prev_joy_reads && tl_ft_count > 0u && tl_ft_count <= tl_ft_max)
      out_steps[tl_ft_count - 1u].flags = static_cast<uint16_t>(end_joy & 0xFFFF);
    if (end_joy == 0)
      lag_frames++;
#ifdef _QUICKERNES_DETECT_BAD_ACCESS
    if (uint8_t* ba = h->emu->get_bad_access_ptr())
    {
      if (*ba != 0)
        bad_any = 1u;
    }
#endif
  }

  h->emu->set_tracecb(nullptr);
  if (h->flat_code_map)
    h->emu->useFlatCodeMap();
  if (out_step_count)
    *out_step_count = tl_ft_count;

  tl_ft_emu = nullptr;
  tl_ft_out = nullptr;
  tl_ft_max = 0u;

  return static_cast<int>((lag_frames & 0xFFFFu) | (static_cast<uint32_t>(bad_any) << 24));
}

const uint8_t* rt_qn_ram_ptr(const RtQuickerNes* h)
{
  return (h && h->emu) ? h->emu->get_low_mem() : nullptr;
}

int rt_qn_peek_code(RtQuickerNes* h, uint16_t addr, uint8_t* out_buf, size_t count)
{
  if (!h || !h->emu || !out_buf)
    return -1;
  for (size_t i = 0; i < count; ++i)
    out_buf[i] = h->emu->peek_code(static_cast<uint16_t>((addr + i) & 0xFFFFu));
  return static_cast<int>(count);
}

int rt_qn_read_domain(const RtQuickerNes* h, int domain_id, uint8_t* out_buf, size_t max_len)
{
  if (!h || !h->emu || !out_buf)
    return -1;
  const uint8_t* src = nullptr;
  size_t avail = 0u;
  get_domain_span(h->emu, static_cast<uint32_t>(domain_id), src, avail);
  if (domain_id < 0 || domain_id > 5)
    return -2;
  if (!src || avail == 0)
    return 0;
  const size_t n = std::min(avail, max_len);
  std::memcpy(out_buf, src, n);
  return static_cast<int>(n);
}

int rt_qn_domain_size(const RtQuickerNes* h, int domain_id)
{
  if (!h || !h->emu || domain_id < 0 || domain_id > 5)
    return -1;
  const uint8_t* src = nullptr;
  size_t avail = 0u;
  get_domain_span(h->emu, static_cast<uint32_t>(domain_id), src, avail);
  return static_cast<int>(avail);
}

int rt_qn_get_regs(const RtQuickerNes* h, uint32_t out_regs6[6])
{
  if (!h || !h->emu || !out_regs6)
    return -1;
  unsigned int regs[6] = {0};
  h->emu->get_regs(regs);
  for (int i = 0; i < 6; ++i)
    out_regs6[i] = static_cast<uint32_t>(regs[i]);
  return 0;
}

int rt_qn_get_joypad_reads(const RtQuickerNes* h)
{
  return (h && h->emu) ? h->emu->get_joypad_read_count() : -1;
}

int rt_qn_get_bad_access(const RtQuickerNes* h)
{
#ifdef _QUICKERNES_DETECT_BAD_ACCESS
  if (!h || !h->emu)
    return -1;
  if (uint8_t* p = const_cast<quickerNES::Emu*>(h->emu)->get_bad_access_ptr())
    return static_cast<int>(*p);
#endif
  return 0;
}

int rt_qn_get_phase_state(const RtQuickerNes* h, uint8_t* out_buf, size_t max_len)
{
  if (!h || !h->emu || !out_buf || max_len < 64)
    return -1;
  uint8_t tmp[128] = {0};
  const size_t n = h->emu->getPhaseState(tmp);
  const size_t copy_n = std::min(n, max_len);
  std::memcpy(out_buf, tmp, copy_n);
  return static_cast<int>(copy_n);
}

int rt_qn_metrohash128(const RtQuickerNes* h, int include_phase, uint64_t out_hi_lo[2])
{
  if (!h || !h->emu || !out_hi_lo)
    return -1;
  compute_metrohash(h, include_phase, out_hi_lo);
  return 0;
}

RtQuickerNesPool* rt_qn_pool_create(const uint8_t* rom_data, size_t rom_len, int workers)
{
  if (!rom_data || rom_len < 16)
    return nullptr;
  const int w_cnt = std::max(1, std::min(16, workers));
  auto* pool = new RtQuickerNesPool();
  pool->rom.assign(rom_data, rom_data + rom_len);
  pool->l2 = std::make_unique<L2DedupTable>();
  pool->workers.reserve(16u);
  for (int i = 0; i < w_cnt; ++i)
  {
    RtQuickerNes* w = create_instance(pool->rom.data(), pool->rom.size());
    if (!w)
    {
      for (auto* existing : pool->workers)
        rt_qn_destroy(existing);
      delete pool;
      return nullptr;
    }
    pool->workers.push_back(w);
  }
  pool->bg_threads.reserve(15u);
  for (int i = 1; i < w_cnt; ++i)
  {
    const size_t wid = static_cast<size_t>(i);
    pool->bg_threads.emplace_back(pool_bg_worker_loop, pool, wid, pool->job_epoch);
  }
  return pool;
}

void rt_qn_pool_destroy(RtQuickerNesPool* pool)
{
  if (!pool)
    return;
  {
    std::lock_guard<std::mutex> guard(pool->pool_mu);
    {
      std::lock_guard<std::mutex> jlk(pool->job_mu);
      pool->stop_threads = true;
    }
    pool->cv_start.notify_all();
    for (auto& th : pool->bg_threads)
    {
      if (th.joinable())
        th.join();
    }
    pool->bg_threads.clear();
    for (auto* w : pool->workers)
      rt_qn_destroy(w);
    pool->workers.clear();
  }
  delete pool;
}

int rt_qn_pool_scale(RtQuickerNesPool* pool, int target_workers)
{
  if (!pool)
    return -1;
  std::lock_guard<std::mutex> guard(pool->pool_mu);
  const size_t want = static_cast<size_t>(std::max(1, std::min(16, target_workers)));
  while (pool->workers.size() < want)
  {
    RtQuickerNes* w = create_instance(pool->rom.data(), pool->rom.size());
    if (!w)
      return -2;
    apply_state_mask_flags(w, pool->state_mask_flags);
    const size_t wid = pool->workers.size();
    pool->workers.push_back(w);
    if (wid >= 1u)
    {
      std::lock_guard<std::mutex> jlk(pool->job_mu);
      pool->bg_threads.emplace_back(pool_bg_worker_loop, pool, wid, pool->job_epoch);
    }
  }
  return static_cast<int>(pool->workers.size());
}

int rt_qn_pool_set_state_mask_flags(RtQuickerNesPool* pool, uint32_t mask_flags)
{
  if (!pool || pool->workers.empty())
    return -1;
  std::lock_guard<std::mutex> guard(pool->pool_mu);
  const uint32_t bits = mask_flags & kAllMaskBits;
  pool->state_mask_flags = bits;
  for (auto* w : pool->workers)
    apply_state_mask_flags(w, bits);
  return static_cast<int>(pool->workers[0]->state_size);
}

size_t rt_qn_pool_state_size(RtQuickerNesPool* pool)
{
  if (!pool || pool->workers.empty())
    return 0u;
  std::lock_guard<std::mutex> guard(pool->pool_mu);
  return pool->workers[0]->state_size;
}

int rt_qn_pool_prime_base_state(
    RtQuickerNesPool* pool,
    const uint8_t* full_state,
    size_t full_len,
    uint32_t mask_flags,
    uint8_t* out_masked_state,
    size_t out_cap)
{
  if (!pool || pool->workers.empty() || !full_state || !out_masked_state)
    return -1;
  std::lock_guard<std::mutex> guard(pool->pool_mu);
  const uint32_t bits = mask_flags & kAllMaskBits;
  try
  {
    for (auto* w : pool->workers)
    {
      apply_state_mask_flags(w, 0u);
      if (full_len != w->state_size)
        return -4;
      jaffarCommon::deserializer::Contiguous d(full_state, full_len);
      w->emu->deserializeState(d);
      if (w->flat_code_map)
        w->emu->useFlatCodeMap();
      apply_state_mask_flags(w, bits);
    }
    pool->state_mask_flags = bits;
    const size_t msz = pool->workers[0]->state_size;
    if (out_cap < msz)
      return -2;
    jaffarCommon::serializer::Contiguous s(out_masked_state, out_cap);
    pool->workers[0]->emu->serializeState(s);
    return static_cast<int>(s.getOutputSize());
  }
  catch (...)
  {
    return -3;
  }
}

void rt_qn_pool_clear_dedup(RtQuickerNesPool* pool)
{
  if (pool && pool->l2)
    pool->l2->clear();
}

int rt_qn_pool_run_batch(
    RtQuickerNesPool* pool,
    const uint8_t* base_state,
    size_t base_state_len,
    const uint8_t* flat_inputs,
    const uint32_t* trial_offsets,
    const uint32_t* trial_lengths,
    uint32_t n_trials,
    const RtWatchSpec* watches,
    uint32_t n_watches,
    uint32_t flags,
    int dedup_mode,
    int each_frame,
    uint32_t max_frames_per_trial,
    uint8_t* out_ram_2kb,
    int64_t* out_watch_final,
    int64_t* out_watch_frames,
    uint64_t* out_hashes_128,
    uint32_t* out_lag_counts,
    uint8_t* out_bad_access,
    uint32_t* out_regs_6,
    uint8_t* out_flags,
    uint64_t* out_frames_total)
{
  if (!pool || !base_state || base_state_len == 0)
    return -1;
  if (n_trials == 0)
  {
    if (out_frames_total)
      *out_frames_total = 0;
    return 0;
  }
  if (!flat_inputs || !trial_offsets || !trial_lengths)
    return -2;

  std::lock_guard<std::mutex> guard(pool->pool_mu);
  const uint32_t mask_bits = (flags & kAllMaskBits) ? (flags & kAllMaskBits) : pool->state_mask_flags;
  const size_t eff_workers = std::min<size_t>(pool->workers.size(), static_cast<size_t>(n_trials));

  BatchJobCtx job;
  job.pool = pool;
  job.base_state = base_state;
  job.base_state_len = base_state_len;
  job.flat_inputs = flat_inputs;
  job.trial_offsets = trial_offsets;
  job.trial_lengths = trial_lengths;
  job.n_trials = n_trials;
  job.watches = watches;
  job.n_watches = n_watches;
  job.flags = flags;
  job.eff_mask = mask_bits;
  job.dedup_mode = dedup_mode;
  job.each_frame = each_frame;
  job.max_frames_per_trial = max_frames_per_trial;
  job.eff_workers = eff_workers;
  job.out_ram_2kb = out_ram_2kb;
  job.out_watch_final = out_watch_final;
  job.out_watch_frames = out_watch_frames;
  job.out_hashes_128 = out_hashes_128;
  job.out_lag_counts = out_lag_counts;
  job.out_bad_access = out_bad_access;
  job.out_regs_6 = out_regs_6;
  job.out_flags = out_flags;

  dispatch_on_pool(pool, eff_workers, &batch_worker_entry, &job);

  if (out_frames_total)
    *out_frames_total = job.total_frames.load(std::memory_order_relaxed);
  return job.first_error.load(std::memory_order_relaxed);
}

int rt_qn_pool_run_explore(
    RtQuickerNesPool* pool,
    const uint8_t* base_states,
    uint32_t n_base_states,
    size_t state_stride,
    const uint32_t* trial_state_indices,
    const uint8_t* flat_inputs,
    const uint32_t* trial_offsets,
    const uint32_t* trial_lengths,
    uint32_t n_trials,
    const RtExploreSpec* spec,
    uint32_t flags,
    int dedup_mode,
    uint32_t max_horizon,
    int save_unique_states,
    RtExploreFrame* out_frames,
    RtExploreTrialOut* out_trials,
    uint8_t* out_ram_2kb,
    uint8_t* out_end_states,
    uint64_t* out_frames_total)
{
  if (!pool || !base_states || n_base_states == 0u || state_stride == 0u || !spec)
    return -1;
  if (n_trials == 0u)
  {
    if (out_frames_total)
      *out_frames_total = 0u;
    return 0;
  }
  if (!flat_inputs || !trial_offsets || !trial_lengths || !out_trials)
    return -2;

  std::lock_guard<std::mutex> guard(pool->pool_mu);
  const uint32_t mask_bits = (flags & kAllMaskBits) ? (flags & kAllMaskBits) : pool->state_mask_flags;
  const size_t eff_workers = std::min<size_t>(pool->workers.size(), static_cast<size_t>(n_trials));

  ExploreJobCtx job;
  job.pool = pool;
  job.base_states = base_states;
  job.n_base_states = n_base_states;
  job.state_stride = state_stride;
  job.trial_state_indices = trial_state_indices;
  job.flat_inputs = flat_inputs;
  job.trial_offsets = trial_offsets;
  job.trial_lengths = trial_lengths;
  job.n_trials = n_trials;
  job.spec = *spec;
  job.flags = flags;
  job.eff_mask = mask_bits;
  job.dedup_mode = dedup_mode;
  job.max_horizon = max_horizon;
  job.save_unique_states = save_unique_states;
  job.eff_workers = eff_workers;
  job.out_frames = out_frames;
  job.out_trials = out_trials;
  job.out_ram_2kb = out_ram_2kb;
  job.out_end_states = out_end_states;

  dispatch_on_pool(pool, eff_workers, &explore_worker_entry, &job);

  if (out_frames_total)
    *out_frames_total = job.total_frames.load(std::memory_order_relaxed);
  return job.first_error.load(std::memory_order_relaxed);
}

int rt_qn_pool_save_states(
    RtQuickerNesPool* pool,
    const uint8_t* base_states,
    uint32_t n_base_states,
    size_t state_stride,
    const uint32_t* req_state_indices,
    const uint8_t* flat_inputs,
    const uint32_t* req_offsets,
    const uint32_t* req_lengths,
    uint32_t n_reqs,
    uint32_t flags,
    uint8_t* out_states,
    uint8_t* out_ram_2kb,
    uint64_t* out_hashes_128)
{
  if (!pool || !base_states || n_base_states == 0u || state_stride == 0u)
    return -1;
  if (n_reqs == 0u)
    return 0;
  if (!req_state_indices || !flat_inputs || !req_offsets || !req_lengths || !out_states)
    return -2;

  std::lock_guard<std::mutex> guard(pool->pool_mu);
  const uint32_t mask_bits = (flags & kAllMaskBits) ? (flags & kAllMaskBits) : pool->state_mask_flags;
  const size_t eff_workers = std::min<size_t>(pool->workers.size(), static_cast<size_t>(n_reqs));

  SaveStatesJobCtx job;
  job.pool = pool;
  job.base_states = base_states;
  job.n_base_states = n_base_states;
  job.state_stride = state_stride;
  job.req_state_indices = req_state_indices;
  job.flat_inputs = flat_inputs;
  job.req_offsets = req_offsets;
  job.req_lengths = req_lengths;
  job.n_reqs = n_reqs;
  job.flags = flags;
  job.eff_mask = mask_bits;
  job.out_states = out_states;
  job.out_ram_2kb = out_ram_2kb;
  job.out_hashes_128 = out_hashes_128;

  dispatch_on_pool(pool, eff_workers, &save_states_worker_entry, &job);
  return job.first_error.load(std::memory_order_relaxed);
}

int rt_qn_run_batch(
    const uint8_t* rom_data,
    size_t rom_len,
    const uint8_t* base_state,
    size_t base_state_len,
    const uint8_t* flat_inputs,
    const uint32_t* trial_offsets,
    const uint32_t* trial_lengths,
    uint32_t n_trials,
    uint32_t flags,
    int dedup_mode,
    int workers,
    uint8_t* out_ram_2kb,
    uint64_t* out_hashes_128,
    uint32_t* out_lag_counts,
    uint8_t* out_bad_access,
    uint32_t* out_regs_6,
    uint8_t* out_flags,
    uint64_t* out_frames_total)
{
  if (!rom_data || rom_len < 16 || !base_state || base_state_len == 0)
    return -1;
  if (n_trials == 0)
  {
    if (out_frames_total)
      *out_frames_total = 0;
    return 0;
  }
  if (!flat_inputs || !trial_offsets || !trial_lengths)
    return -2;
  RtQuickerNesPool* tmp_pool = rt_qn_pool_create(rom_data, rom_len, std::min<int>(workers, static_cast<int>(n_trials)));
  if (!tmp_pool)
    return -3;
  const int rc = rt_qn_pool_run_batch(
      tmp_pool,
      base_state,
      base_state_len,
      flat_inputs,
      trial_offsets,
      trial_lengths,
      n_trials,
      nullptr,
      0u,
      flags,
      dedup_mode,
      0,
      0u,
      out_ram_2kb,
      nullptr,
      nullptr,
      out_hashes_128,
      out_lag_counts,
      out_bad_access,
      out_regs_6,
      out_flags,
      out_frames_total);
  rt_qn_pool_destroy(tmp_pool);
  return rc;
}

} // extern "C"
