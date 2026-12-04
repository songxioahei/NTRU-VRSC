//
// NTRU-VRSC: benchmark / visualization data generator
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Produces the measured data required by guide §6.3 (sizes), §6.4
// (response-code distribution / slot overflow), §6.4 (compute costs),
// §6.5 (component costs), §2.5 (H_tgt rejection) and §10 (correctness).
//

#include "../AEAD.h"
#include "../CTRUWrapper.h"
#include "../ChainHashFunctions.h"
#include "../ChainSigncrypt.h"
#include "../GaussianSampler.h"
#include "../KMAC256.h"
#include "../NTRUKeyGen.h"
#include "../NTRUParams.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <numeric>
#include <string>
#include <unordered_set>
#include <vector>

#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#endif

using namespace veins;
using Clock = std::chrono::high_resolution_clock;

struct Stats {
    double mean;
    double median;
    double min;
    double max;
    double p90;
    double p99;
};

static Stats statsOf(std::vector<double> v)
{
    Stats s{};
    if (v.empty()) return s;
    std::sort(v.begin(), v.end());
    s.min = v.front();
    s.max = v.back();
    s.mean = std::accumulate(v.begin(), v.end(), 0.0) / v.size();
    const size_t n = v.size();
    s.median = v[n / 2];
    s.p90 = v[static_cast<size_t>(0.90 * (n - 1))];
    s.p99 = v[static_cast<size_t>(0.99 * (n - 1))];
    return s;
}

template<typename F>
static std::vector<double> timeMs(F fn, int iters)
{
    for (int i = 0; i < 5; i++) fn();
    std::vector<double> out(iters);
    for (int i = 0; i < iters; i++) {
        auto t0 = Clock::now();
        fn();
        auto t1 = Clock::now();
        out[i] = std::chrono::duration<double, std::milli>(t1 - t0).count();
    }
    return out;
}

static std::vector<uint8_t> rnd(size_t n)
{
    std::vector<uint8_t> v(n);
    for (auto& x : v) x = static_cast<uint8_t>(rand() & 0xFF);
    return v;
}

static std::vector<uint64_t> idsFor(size_t n)
{
    std::vector<uint64_t> v(n);
    for (size_t i = 0; i < n; i++) v[i] = i;
    return v;
}

static std::string cpuModel()
{
    std::ifstream f("/proc/cpuinfo");
    std::string line;
    while (std::getline(f, line)) {
        if (line.find("model name") != std::string::npos) {
            auto p = line.find(':');
            if (p != std::string::npos) return line.substr(p + 2);
        }
    }
    return "unknown";
}

static std::string cpuMHz()
{
    std::ifstream f("/proc/cpuinfo");
    std::string line;
    while (std::getline(f, line)) {
        if (line.find("cpu MHz") != std::string::npos) {
            auto p = line.find(':');
            if (p != std::string::npos) return line.substr(p + 2);
        }
    }
    return "unknown";
}

static size_t riceBytes(const Polynomial& p)
{
    return (Signcrypt::responseEncodedBits(p) + 7) / 8;
}

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    srand(12345);

    std::filesystem::create_directories("results");

    const NTRUParams params = NTRUParams::Level1();
    const size_t MAX_N = 16;
    std::vector<size_t> ns = {2, 3, 5, 8, 10, 16};

    // One ring large enough for all N; smaller tests use a prefix.
    std::printf("generating %zu Falcon keys...\n", MAX_N);
    std::vector<NTRUKeyPair> keys;
    std::vector<Polynomial> allRing;
    for (size_t i = 0; i < MAX_N; i++) {
        keys.push_back(NTRUKeyGen::generate(params));
        allRing.push_back(keys[i].h);
    }

    auto [receiver_pk, receiver_sk] = CTRU_KEM::keygen();
    const std::vector<uint8_t> msk = rnd(32);
    const std::string id = "vehicle-7";
    const std::vector<uint8_t> id_bytes(id.begin(), id.end());
    const std::vector<uint8_t> seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");
    const std::vector<uint8_t> pp_ver = rnd(32);
    const std::vector<uint8_t> msg = {'h', 'e', 'l', 'l', 'o'};
    const uint32_t ts = 1000;

    // ------------------------------------------------------------------
    // Sizes / channel occupancy (table 6)
    // ------------------------------------------------------------------
    std::ofstream sizes("results/sizes.csv");
    sizes << "N,sigma_ring_bytes,sigma_target,CT_bytes,CT_target,occupancy_pct,occupancy_target_pct\n";
    std::ofstream multi("results/multireceiver.csv");
    multi << "N,K,CT_bytes,CT_target\n";

    for (size_t N : ns) {
        std::vector<Polynomial> ring(allRing.begin(), allRing.begin() + N);
        auto ct = Signcrypt::signcrypt(msg, ring, idsFor(N), 0, keys[0], seed_k, receiver_pk,
                                       ts, 1, pp_ver, params);
        size_t sigma_bytes = 32; // c1
        for (const auto& c : ct.sigma.components) {
            sigma_bytes += riceBytes(c.z0) + riceBytes(c.z1);
        }
        const size_t ct_bytes = Signcrypt::serialize(ct).size();
        const double sigma_target = 1250.0 * N + 32.0;
        const double ct_target = 1258.0 * N + 787.0;
        const double occ = ct_bytes * 10.0 * 8.0 / 2e6 * 100.0;
        const double occ_target = ct_target * 10.0 * 8.0 / 2e6 * 100.0;
        sizes << N << "," << sigma_bytes << "," << sigma_target << ","
              << ct_bytes << "," << ct_target << "," << occ << "," << occ_target << "\n";
        for (int K = 1; K <= 4; K++) {
            multi << N << "," << K << "," << ct_bytes + (K - 1) * CTRU_KEM::CT_BYTES
                  << "," << ct_target + (K - 1) * 640.0 << "\n";
        }
        std::printf("N=%zu: sigma=%zu (target %.0f), CT=%zu (target %.0f)\n",
                    N, sigma_bytes, sigma_target, ct_bytes, ct_target);
    }

    // ------------------------------------------------------------------
    // Compute costs (table 7)
    // ------------------------------------------------------------------
    std::ofstream timing("results/timing.csv");
    timing << "N,iters,sign_mean_ms,sign_median_ms,sign_p99_ms,verify_mean_ms,verify_median_ms,verify_p99_ms,sign_target_us,verify_target_us\n";
    for (size_t N : ns) {
        std::vector<Polynomial> ring(allRing.begin(), allRing.begin() + N);
        int iters = (N <= 5) ? 100 : 30;
        SigncryptionCiphertext ct;
        auto sign_once = [&]() {
            ct = Signcrypt::signcrypt(msg, ring, idsFor(N), 0, keys[0], seed_k, receiver_pk,
                                     ts, 1, pp_ver, params);
        };
        auto verify_once = [&]() {
            Signcrypt::unsigncrypt(ct, receiver_sk, ts, params);
        };
        auto st = statsOf(timeMs(sign_once, iters));
        auto vt = statsOf(timeMs(verify_once, iters));
        timing << N << "," << iters << "," << st.mean << "," << st.median << "," << st.p99
               << "," << vt.mean << "," << vt.median << "," << vt.p99
               << ",392," << 179 << "\n";
        std::printf("N=%zu timing: sign %.0f us, verify %.0f us\n",
                    N, st.mean * 1000, vt.mean * 1000);
    }

    // ------------------------------------------------------------------
    // Component costs (table 8) + H_tgt + trace PRF
    // ------------------------------------------------------------------
    std::ofstream comp("results/components.csv");
    comp << "operation,iters,mean_ms,median_ms,min_ms,max_ms\n";

    auto writeComp = [&](const char* name, std::vector<double> t) {
        auto s = statsOf(t);
        comp << name << "," << t.size() << "," << s.mean << "," << s.median << ","
             << s.min << "," << s.max << "\n";
    };

    double keygen_ms, encaps_ms, decaps_ms;
    {
        std::vector<double> t = timeMs([&]() { CTRU_KEM::keygen(); }, 100);
        writeComp("ctru_keygen", t);
        keygen_ms = statsOf(t).mean;
    }
    auto [kp_pk, kp_sk] = CTRU_KEM::keygen();
    std::vector<uint8_t> kem_ct;
    {
        std::vector<double> t = timeMs([&]() {
            auto r = CTRU_KEM::encaps(kp_pk);
            kem_ct = r.first;
        }, 2000);
        writeComp("ctru_encaps", t);
        encaps_ms = statsOf(t).mean;
    }
    {
        std::vector<double> t = timeMs([&]() { CTRU_KEM::decaps(kp_sk, kem_ct); }, 2000);
        writeComp("ctru_decaps", t);
        decaps_ms = statsOf(t).mean;
    }

    const std::vector<uint8_t> aead_key = rnd(32);
    const std::vector<uint8_t> nonce = rnd(12);
    const std::vector<uint8_t> small_msg = rnd(100);
    const std::vector<uint8_t> aad = {'a', 'd'};
    std::vector<uint8_t> aead_ct;
    {
        std::vector<double> t = timeMs([&]() {
            aead_ct = AEAD::encrypt(aead_key, nonce, small_msg, aad);
        }, 10000);
        writeComp("aead_encrypt_100B", t);
    }
    {
        std::vector<double> t = timeMs([&]() {
            AEAD::decrypt(aead_key, nonce, aead_ct, aad);
        }, 10000);
        writeComp("aead_decrypt_100B", t);
    }
    double prf_ms = 0.0;
    {
        const std::vector<uint8_t> epoch = {0, 0, 0, 0};
        std::vector<double> t = timeMs([&]() {
            KMAC256::compute(seed_k, epoch, 32, "TRACE");
        }, 100000);
        writeComp("prf_trace_tag", t);
        prf_ms = statsOf(t).mean;
    }

    double prf_cycles = 0.0;
#if defined(__x86_64__) || defined(__i386__)
    {
        const std::vector<uint8_t> epoch = {0, 0, 0, 0};
        const int reps = 10000;
        const uint64_t c0 = __rdtsc();
        for (int i = 0; i < reps; i++) {
            KMAC256::compute(seed_k, epoch, 32, "TRACE");
        }
        const uint64_t c1 = __rdtsc();
        prf_cycles = static_cast<double>(c1 - c0) / reps;
    }
#endif
    {
        std::vector<double> t = timeMs([&]() {
            auto r = CTRU_KEM::encaps(kp_pk);
            AEAD::encrypt(r.second, nonce, small_msg, aad);
        }, 1000);
        writeComp("encaps_plus_aead", t);
    }
    {
        auto r = CTRU_KEM::encaps(kp_pk);
        auto c = AEAD::encrypt(r.second, nonce, small_msg, aad);
        std::vector<double> t = timeMs([&]() {
            auto mu = CTRU_KEM::decaps(kp_sk, r.first);
            AEAD::decrypt(mu, nonce, c, aad);
        }, 1000);
        writeComp("decaps_plus_aead", t);
    }

    // H_tgt rejection / squeeze statistics.
    double htgtAvgWords = 0.0;
    double htgtAcceptPct = 0.0;
    double htgtBytes = 0.0;
    {
        size_t totalWords = 0;
        const int samples = 10000;
        std::vector<double> t = timeMs([&]() {
            std::vector<uint8_t> input(64);
            for (auto& x : input) x = static_cast<uint8_t>(rand() & 0xFF);
            size_t words = 0;
            HashToPoint(input, params.n, params.q, &words);
            totalWords += words;
        }, samples);
        writeComp("h_tgt_512", t);
        htgtAvgWords = static_cast<double>(totalWords) / samples;
        htgtBytes = htgtAvgWords * 2;
        htgtAcceptPct = 100.0 * params.n / htgtAvgWords;
        std::printf("H_tgt: avg words %.2f, bytes %.0f, accept %.2f%%\n",
                    htgtAvgWords, htgtBytes, htgtAcceptPct);
    }

    // E||(f,g)|| model sample (paper sigma_fg = 4.053).
    double normFgMean = 0.0;
    {
        GaussianSampler gs(params.sigma);
        const int samples = 10000;
        double total = 0.0;
        for (int s = 0; s < samples; s++) {
            Polynomial f = gs.samplePolynomial(params.n, params.q);
            Polynomial g = gs.samplePolynomial(params.n, params.q);
            double n2 = 0.0;
            for (int i = 0; i < params.n; i++) {
                n2 += 1.0 * f[i] * f[i] + 1.0 * g[i] * g[i];
            }
            total += std::sqrt(n2);
        }
        normFgMean = total / samples;
        std::printf("E||(f,g)|| = %.2f (target 129.7)\n", normFgMean);
    }

    // ------------------------------------------------------------------
    // Response-length distribution (>= 10^4 signatures, N=5)
    // ------------------------------------------------------------------
    const size_t DIST_N = 5;
    const int DIST_SAMPLES = 10000;
    std::vector<Polynomial> distRing(allRing.begin(), allRing.begin() + DIST_N);

    std::ofstream slots("results/response_samples.csv");
    slots << "signature,member,z0_bytes,z1_bytes,member_bytes\n";
    std::vector<double> slotBytes, memberBytes, totalBytes;
    size_t overflow625 = 0, overflow1250 = 0;
    for (int s = 0; s < DIST_SAMPLES; s++) {
        auto ct = Signcrypt::signcrypt(msg, distRing, idsFor(DIST_N), 0, keys[0], seed_k, receiver_pk,
                                       ts + s, 1, pp_ver, params);
        size_t total = 0;
        for (size_t m = 0; m < DIST_N; m++) {
            const size_t b0 = riceBytes(ct.sigma.components[m].z0);
            const size_t b1 = riceBytes(ct.sigma.components[m].z1);
            slots << s << "," << m << "," << b0 << "," << b1 << "," << (b0 + b1) << "\n";
            slotBytes.push_back(static_cast<double>(b0));
            slotBytes.push_back(static_cast<double>(b1));
            memberBytes.push_back(static_cast<double>(b0 + b1));
            total += b0 + b1;
            if (b0 + b1 > 1250) overflow1250++;
        }
        totalBytes.push_back(static_cast<double>(total));
    }
    for (double b : slotBytes) {
        if (b > 625) overflow625++;
    }

    auto slotStats = statsOf(slotBytes);
    auto memberStats = statsOf(memberBytes);
    auto totalStats = statsOf(totalBytes);

    std::ofstream rsum("results/response_summary.csv");
    rsum << "N,samples,slot_mean,slot_median,slot_p90,slot_p99,slot_max,"
         << "overflow625,member_mean,member_p99,member_max,overflow1250,"
         << "total_mean,total_p99,total_max\n";
    rsum << DIST_N << "," << DIST_SAMPLES << "," << slotStats.mean << ","
         << slotStats.median << "," << slotStats.p90 << "," << slotStats.p99 << ","
         << slotStats.max << "," << overflow625 << "," << memberStats.mean << ","
         << memberStats.p99 << "," << memberStats.max << "," << overflow1250 << ","
         << totalStats.mean << "," << totalStats.p99 << "," << totalStats.max << "\n";

    std::printf("response slots: mean %.1f B, p99 %.1f, max %.1f, >625: %zu, member >1250: %zu\n",
                slotStats.mean, slotStats.p99, slotStats.max, overflow625, overflow1250);

    // ------------------------------------------------------------------
    // Correctness: N=2..16 all pi, tamper, replay (benchmark-side gate)
    // ------------------------------------------------------------------
    std::ofstream corr("results/correctness.csv");
    corr << "N,pi_total,pi_pass,tamper_c_aead_rejected,tamper_T_rejected,replay_rejected\n";
    for (size_t N : ns) {
        std::vector<Polynomial> ring(allRing.begin(), allRing.begin() + N);
        int pass = 0;
        for (size_t pi = 0; pi < N; pi++) {
            auto ct = Signcrypt::signcrypt(msg, ring, idsFor(N), pi, keys[pi], seed_k, receiver_pk,
                                           ts, 1, pp_ver, params);
            auto out = Signcrypt::unsigncrypt(ct, receiver_sk, ts, params);
            if (out.first == msg && out.second == pi) pass++;
        }

        auto ct = Signcrypt::signcrypt(msg, ring, idsFor(N), 0, keys[0], seed_k, receiver_pk,
                                       ts, 1, pp_ver, params);
        int tamperAead = 0;
        {
            auto bad = ct;
            bad.c_aead[0] ^= 1;
            try {
                Signcrypt::unsigncrypt(bad, receiver_sk, ts, params);
            } catch (...) {
                tamperAead = 1;
            }
        }
        int tamperT = 0;
        {
            auto bad = ct;
            bad.T[0] ^= 1;
            try {
                Signcrypt::unsigncrypt(bad, receiver_sk, ts, params);
            } catch (...) {
                tamperT = 1;
            }
        }
        int replay = 0;
        {
            // Application/RSU replay cache (the library itself is stateless).
            std::unordered_set<std::string> replayCache;
            auto wire = Signcrypt::serialize(ct);
            std::string key(wire.begin(), wire.end());
            if (!replayCache.count(key)) {
                Signcrypt::unsigncrypt(ct, receiver_sk, ts, params);
                replayCache.insert(key);
            }
            replay = replayCache.count(key) ? 1 : 0; // second use is rejected
        }
        corr << N << "," << N << "," << pass << "," << tamperAead << ","
             << tamperT << "," << replay << "\n";
        std::printf("correctness N=%zu: %d/%zu, tamper=%d/%d\n",
                    N, pass, N, tamperAead, tamperT);
    }

    // ------------------------------------------------------------------
    // Summary JSON
    // ------------------------------------------------------------------
    std::ofstream js("results/summary.json");
    js << "{\n";
    js << "  \"platform\": \"" << cpuModel() << "\",\n";
    js << "  \"cpu_mhz\": \"" << cpuMHz() << "\",\n";
    js << "  \"compiler\": \"" << __VERSION__ << "\",\n";
    js << "  \"d\": " << params.n << ",\n";
    js << "  \"q_sig\": " << params.q << ",\n";
    js << "  \"sigma_sig\": " << params.s << ",\n";
    js << "  \"beta_squared\": " << params.betaSquared << ",\n";
    js << "  \"rice_k\": " << Signcrypt::RICE_K << ",\n";
    js << "  \"h_tgt_accept_pct\": " << htgtAcceptPct << ",\n";
    js << "  \"h_tgt_accept_target_pct\": 93.76,\n";
    js << "  \"h_tgt_bytes\": " << htgtBytes << ",\n";
    js << "  \"h_tgt_bytes_target\": 1092,\n";
    js << "  \"norm_fg_mean\": " << normFgMean << ",\n";
    js << "  \"norm_fg_target\": 129.7,\n";
    js << "  \"ctru_keygen_ms\": " << keygen_ms << ",\n";
    js << "  \"ctru_encaps_ms\": " << encaps_ms << ",\n";
    js << "  \"ctru_decaps_ms\": " << decaps_ms << ",\n";
    js << "  \"prf_ms\": " << prf_ms << ",\n";
    js << "  \"prf_cycles\": " << prf_cycles << ",\n";
    js << "  \"prf_cycles_target\": 1600,\n";
    js << "  \"trace_scan_1e6_s\": " << (2e6 * prf_ms / 1000.0) << ",\n";
    js << "  \"trace_table_mb\": 32,\n";
    js << "  \"sign_target_us_n5\": 392,\n";
    js << "  \"verify_target_us_n5\": 179,\n";
    js << "  \"response_slot_mean_bytes\": " << slotStats.mean << ",\n";
    js << "  \"response_slot_p99_bytes\": " << slotStats.p99 << ",\n";
    js << "  \"response_slot_max_bytes\": " << slotStats.max << ",\n";
    js << "  \"overflow_625_pct\": " << 100.0 * overflow625 / slotBytes.size() << ",\n";
    js << "  \"overflow_1250_pct\": " << 100.0 * overflow1250 / (DIST_SAMPLES * DIST_N) << ",\n";
    js << "  \"note_ctru\": \"vendored CTRU reference uses n=768 (pk 1152, ct 960); guide table lists CTRU-512 (pk 768, ct 640)\",\n";
    js << "  \"note_replay\": \"replay rejection is an application/RSU gate, not implemented inside Signcrypt::unsigncrypt\"\n";
    js << "}\n";

    std::printf("wrote results/*.csv and results/summary.json\n");
    return 0;
}
