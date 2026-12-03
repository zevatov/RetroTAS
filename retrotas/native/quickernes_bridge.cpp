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

constexpr uint8_t kOutDedupL1 = 1u << 0;
constexpr uint8_t kOutDedupL2 = 1u << 1;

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

struct RtWatchSpec
{
  uint32_t domain_id; // 0=RAM, 1=OAM, 2=WRAM, 3=CIRAM, 4=PALRAM
  uint32_t address;
  uint8_t width;      // 1, 2, or 4
  uint8_t is_signed;  // 0 or 1
  uint16_t pad;
};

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

thread_local std::vector<RtTraceStep>* tl_trace_vec = nullptr;
thread_local uint32_t tl_trace_frame = 0;
thread_local size_t tl_trace_limit = 0;
thread_local size_t tl_rom_budget = 0;
thread_local size_t tl_rom_used = 0;
thread_local bool tl_capture_rom_frame = false;

void rt_trace_trampoline(unsigned int* dest)
{
  if (!tl_trace_vec)
    return;
  const uint16_t pc = static_cast<uint16_t>(dest[4] & 0xFFFFu);
  const bool is_non_rom = (pc < 0x8000u);
  if (!is_non_rom)
  {
    if (!tl_capture_rom_frame || tl_rom_used >= tl_rom_budget)
      return;
    tl_rom_used++;
  }
  else if (tl_trace_vec->size() >= tl_trace_limit)
  {
    return;
  }
  RtTraceStep st;
  st.frame = tl_trace_frame;
  st.pc = pc;
  st.opcode = static_cast<uint8_t>(dest[6] & 0xFFu);
  st.a = static_cast<uint8_t>(dest[0] & 0xFFu);
  st.x = static_cast<uint8_t>(dest[1] & 0xFFu);
  st.y = static_cast<uint8_t>(dest[2] & 0xFFu);
  st.sp = static_cast<uint8_t>(dest[3] & 0xFFu);
  st.p = static_cast<uint8_t>(dest[5] & 0xFFu);
  st.pad = 0u;
  tl_trace_vec->push_back(st);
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
  const uint32_t bits = mask_flags & (kBatchMaskApur | kBatchMaskChrr | kBatchMaskNtab);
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

inline void compute_metrohash(const RtQuickerNes* h, int include_phase, uint64_t out_hi_lo[2])
{
  MetroHash128 hasher;
  const uint8_t* low = h->emu->get_low_mem();
  hasher.Update(low, 0x800u);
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

struct BatchJobDesc
{
  const uint8_t* base_state = nullptr;
  size_t base_state_len = 0;
  const uint8_t* flat_inputs = nullptr;
  const uint32_t* trial_offsets = nullptr;
  const uint32_t* trial_lengths = nullptr;
  uint32_t n_trials = 0;
  const RtWatchSpec* watches = nullptr;
  uint32_t n_watches = 0;
  uint32_t flags = 0;
  int dedup_mode = 0;
  int each_frame = 0;
  uint32_t max_frames_per_trial = 0;
  uint8_t* out_ram_2kb = nullptr;
  int64_t* out_watch_final = nullptr;
  int64_t* out_watch_frames = nullptr;
  uint64_t* out_hashes_128 = nullptr;
  uint32_t* out_lag_counts = nullptr;
  uint8_t* out_bad_access = nullptr;
  uint32_t* out_regs_6 = nullptr;
  uint8_t* out_flags = nullptr;
};

int run_job_on_workers(
    const std::vector<RtQuickerNes*>& workers_vec,
    L2DedupTable* l2_table,
    const BatchJobDesc& job,
    uint64_t* out_frames_total)
{
  const uint32_t n_trials = job.n_trials;
  if (n_trials == 0)
  {
    if (out_frames_total)
      *out_frames_total = 0;
    return 0;
  }
  const size_t eff_workers = std::min<size_t>(workers_vec.size(), static_cast<size_t>(n_trials));
  const bool render_on = (job.flags & kBatchRender) != 0;
  const bool flat_map = (job.flags & kBatchFlatMap) != 0;

  std::atomic<uint32_t> next_idx{0};
  std::atomic<uint64_t> total_frames{0};
  std::atomic<int> first_error{0};

  auto worker_fn = [&](size_t worker_id) {
    RtQuickerNes* inst = workers_vec[worker_id];
    apply_state_mask_flags(inst, job.flags);
    if (job.base_state_len < inst->state_size)
    {
      first_error.store(-4);
      return;
    }
    if (flat_map != inst->flat_code_map)
    {
      if (flat_map) inst->emu->useFlatCodeMap();
      else inst->emu->usePagedCodeMap();
      inst->flat_code_map = flat_map;
    }
    inst->emu->set_rendering(render_on);

    std::unordered_set<uint64_t> l1_seen;
    if (job.dedup_mode >= 1)
      l1_seen.reserve(std::max<size_t>(64, n_trials / std::max<size_t>(1, eff_workers) + 8));

    while (true)
    {
      const uint32_t t = next_idx.fetch_add(1u, std::memory_order_relaxed);
      if (t >= n_trials)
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
      total_frames.fetch_add(len, std::memory_order_relaxed);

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
          else if (l2_table && !l2_table->insert_if_new(fold))
            dflag |= kOutDedupL2;
        }
      }
      if (job.out_flags)
        job.out_flags[t] = dflag;
    }
  };

  if (eff_workers <= 1)
  {
    worker_fn(0u);
  }
  else
  {
    std::vector<std::thread> threads;
    threads.reserve(eff_workers);
    for (size_t w = 0; w < eff_workers; ++w)
      threads.emplace_back(worker_fn, w);
    for (auto& th : threads)
      th.join();
  }

  if (out_frames_total)
    *out_frames_total = total_frames.load();
  return first_error.load();
}

} // namespace

extern "C" {

struct RtQuickerNesPool
{
  std::vector<uint8_t> rom;
  std::vector<RtQuickerNes*> workers;
  std::unique_ptr<L2DedupTable> l2;
  std::mutex pool_mu;
};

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
    if (enabled)
      h->emu->enableStateBlock(blk);
    else
      h->emu->disableStateBlock(blk);
    if (blk == "APUR")
      h->state_mask_flags = enabled ? (h->state_mask_flags & ~kBatchMaskApur) : (h->state_mask_flags | kBatchMaskApur);
    else if (blk == "CHRR")
      h->state_mask_flags = enabled ? (h->state_mask_flags & ~kBatchMaskChrr) : (h->state_mask_flags | kBatchMaskChrr);
    else if (blk == "NTAB")
      h->state_mask_flags = enabled ? (h->state_mask_flags & ~kBatchMaskNtab) : (h->state_mask_flags | kBatchMaskNtab);
    h->state_size = compute_state_size(h->emu);
    return 0;
  }
  catch (...)
  {
    set_error(h, "invalid state block name");
    return -2;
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
  if (!h || !h->emu || !in_buf || buf_len < h->state_size)
    return -1;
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
    steps.reserve(std::min<size_t>(max_steps, 32768u));
    tl_trace_vec = &steps;
    tl_trace_limit = max_steps;
    tl_rom_budget = max_steps / 2u;
    tl_rom_used = 0u;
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
      if (i >= rom_trace_frames && i >= 600u)
      {
        h->emu->set_tracecb(nullptr);
        tl_trace_vec = nullptr;
        if (h->flat_code_map)
          h->emu->useFlatCodeMap();
      }
      else
      {
        tl_capture_rom_frame = (n_frames <= 4u) || (i == 0u) || (i + 2u >= rom_trace_frames && i < rom_trace_frames);
        if (i + 2u >= rom_trace_frames && tl_rom_used >= tl_rom_budget)
          tl_rom_budget = max_steps - max_steps / 4u;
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

const uint8_t* rt_qn_ram_ptr(const RtQuickerNes* h)
{
  return (h && h->emu) ? h->emu->get_low_mem() : nullptr;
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
  pool->workers.reserve(static_cast<size_t>(w_cnt));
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
  return pool;
}

void rt_qn_pool_destroy(RtQuickerNesPool* pool)
{
  if (!pool)
    return;
  std::lock_guard<std::mutex> guard(pool->pool_mu);
  for (auto* w : pool->workers)
    rt_qn_destroy(w);
  pool->workers.clear();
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
    pool->workers.push_back(w);
  }
  return static_cast<int>(pool->workers.size());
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
  if (n_trials > 0 && (!flat_inputs || !trial_offsets || !trial_lengths))
    return -2;
  std::lock_guard<std::mutex> guard(pool->pool_mu);
  BatchJobDesc job;
  job.base_state = base_state;
  job.base_state_len = base_state_len;
  job.flat_inputs = flat_inputs;
  job.trial_offsets = trial_offsets;
  job.trial_lengths = trial_lengths;
  job.n_trials = n_trials;
  job.watches = watches;
  job.n_watches = n_watches;
  job.flags = flags;
  job.dedup_mode = dedup_mode;
  job.each_frame = each_frame;
  job.max_frames_per_trial = max_frames_per_trial;
  job.out_ram_2kb = out_ram_2kb;
  job.out_watch_final = out_watch_final;
  job.out_watch_frames = out_watch_frames;
  job.out_hashes_128 = out_hashes_128;
  job.out_lag_counts = out_lag_counts;
  job.out_bad_access = out_bad_access;
  job.out_regs_6 = out_regs_6;
  job.out_flags = out_flags;
  return run_job_on_workers(pool->workers, pool->l2.get(), job, out_frames_total);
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
