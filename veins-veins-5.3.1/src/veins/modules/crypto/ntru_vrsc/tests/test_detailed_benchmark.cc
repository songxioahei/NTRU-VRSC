//
// NTRU-VRSC: 详细性能基准测试
// 用于论文数据收集
//
// 测试内容：
// 1. 不同消息大小的性能
// 2. 批量处理性能
// 3. 资源使用统计
// 4. 性能曲线数据
//

#include "../KMAC256.h"
#include "../AEAD.h"
#include "../CTRUWrapper.h"
#include <iostream>
#include <fstream>
#include <chrono>
#include <vector>
#include <cmath>
#include <iomanip>
#include <cassert>
#include <algorithm>

using namespace std;
using namespace std::chrono;
using namespace veins;

// 性能统计结构
struct PerformanceStats {
    double mean;
    double median;
    double stddev;
    double min;
    double max;
    vector<double> samples;
};

// 计算统计数据
PerformanceStats calculateStats(vector<double>& times) {
    PerformanceStats stats;
    stats.samples = times;

    if (times.empty()) return stats;

    // 排序
    sort(times.begin(), times.end());

    // 最小值和最大值
    stats.min = times.front();
    stats.max = times.back();

    // 中位数
    size_t n = times.size();
    if (n % 2 == 0) {
        stats.median = (times[n/2-1] + times[n/2]) / 2.0;
    } else {
        stats.median = times[n/2];
    }

    // 平均值
    double sum = 0;
    for (double t : times) sum += t;
    stats.mean = sum / n;

    // 标准差
    double variance = 0;
    for (double t : times) {
        variance += (t - stats.mean) * (t - stats.mean);
    }
    stats.stddev = sqrt(variance / n);

    return stats;
}

// 生成随机数据
vector<uint8_t> random_data(size_t size) {
    vector<uint8_t> data(size);
    for (size_t i = 0; i < size; i++) {
        data[i] = rand() % 256;
    }
    return data;
}

// 测试1: 追溯标签性能 vs 迭代次数
void test_trace_tag_iterations() {
    cout << "\n========================================" << endl;
    cout << "Test 1: Trace Tag - Iterations" << endl;
    cout << "========================================" << endl;

    ofstream csv("performance_trace_tag_iterations.csv");
    csv << "iterations,mean_ms,median_ms,stddev_ms,min_ms,max_ms\n";

    auto seed = random_data(32);
    vector<int> iteration_counts = {10, 100, 1000, 5000, 10000};

    for (int iterations : iteration_counts) {
        vector<double> times;

        for (int i = 0; i < iterations; i++) {
            uint32_t epoch = i;
            vector<uint8_t> input = {'T', 'A', 'G'};
            input.push_back((epoch >> 24) & 0xFF);
            input.push_back((epoch >> 16) & 0xFF);
            input.push_back((epoch >> 8) & 0xFF);
            input.push_back(epoch & 0xFF);

            auto start = high_resolution_clock::now();
            auto tag = KMAC256::compute(seed, input, 32, "TRACE");
            auto end = high_resolution_clock::now();

            double time_ms = duration_cast<nanoseconds>(end - start).count() / 1000000.0;
            times.push_back(time_ms);
        }

        auto stats = calculateStats(times);

        cout << "Iterations: " << iterations << endl;
        cout << "  Mean:   " << fixed << setprecision(6) << stats.mean << " ms" << endl;
        cout << "  Median: " << stats.median << " ms" << endl;
        cout << "  StdDev: " << stats.stddev << " ms" << endl;
        cout << "  Min:    " << stats.min << " ms" << endl;
        cout << "  Max:    " << stats.max << " ms" << endl;

        csv << iterations << "," << stats.mean << "," << stats.median << ","
            << stats.stddev << "," << stats.min << "," << stats.max << "\n";
    }

    csv.close();
    cout << "\n✓ Data saved to: performance_trace_tag_iterations.csv" << endl;
}

// 测试2: AEAD性能 vs 消息大小
void test_aead_message_sizes() {
    cout << "\n========================================" << endl;
    cout << "Test 2: AEAD - Message Sizes" << endl;
    cout << "========================================" << endl;

    ofstream csv("performance_aead_message_sizes.csv");
    csv << "message_size_bytes,operation,mean_ms,median_ms,stddev_ms,min_ms,max_ms,throughput_mbps\n";

    auto key = random_data(32);
    auto nonce = random_data(12);
    auto aad = random_data(32);

    vector<size_t> message_sizes = {10, 50, 100, 500, 1024, 2048, 5120, 10240};
    int iterations = 1000;

    for (size_t size : message_sizes) {
        auto message = random_data(size);

        // 加密测试
        vector<double> enc_times;
        for (int i = 0; i < iterations; i++) {
            auto start = high_resolution_clock::now();
            auto ct = AEAD::encrypt(key, nonce, message, aad);
            auto end = high_resolution_clock::now();

            double time_ms = duration_cast<nanoseconds>(end - start).count() / 1000000.0;
            enc_times.push_back(time_ms);
        }

        auto enc_stats = calculateStats(enc_times);
        double enc_throughput = (size * 8.0) / (enc_stats.mean * 1000.0); // Mbps

        // 解密测试
        auto ciphertext = AEAD::encrypt(key, nonce, message, aad);
        vector<double> dec_times;
        for (int i = 0; i < iterations; i++) {
            auto start = high_resolution_clock::now();
            auto pt = AEAD::decrypt(key, nonce, ciphertext, aad);
            auto end = high_resolution_clock::now();

            double time_ms = duration_cast<nanoseconds>(end - start).count() / 1000000.0;
            dec_times.push_back(time_ms);
        }

        auto dec_stats = calculateStats(dec_times);
        double dec_throughput = (size * 8.0) / (dec_stats.mean * 1000.0); // Mbps

        cout << "\nMessage size: " << size << " bytes" << endl;
        cout << "  Encryption:" << endl;
        cout << "    Mean:       " << fixed << setprecision(6) << enc_stats.mean << " ms" << endl;
        cout << "    Throughput: " << fixed << setprecision(2) << enc_throughput << " Mbps" << endl;
        cout << "  Decryption:" << endl;
        cout << "    Mean:       " << fixed << setprecision(6) << dec_stats.mean << " ms" << endl;
        cout << "    Throughput: " << fixed << setprecision(2) << dec_throughput << " Mbps" << endl;

        csv << size << ",encrypt," << enc_stats.mean << "," << enc_stats.median << ","
            << enc_stats.stddev << "," << enc_stats.min << "," << enc_stats.max << ","
            << enc_throughput << "\n";

        csv << size << ",decrypt," << dec_stats.mean << "," << dec_stats.median << ","
            << dec_stats.stddev << "," << dec_stats.min << "," << dec_stats.max << ","
            << dec_throughput << "\n";
    }

    csv.close();
    cout << "\n✓ Data saved to: performance_aead_message_sizes.csv" << endl;
}

// 测试3: CTRU-KEM详细性能
void test_ctru_kem_detailed() {
    cout << "\n========================================" << endl;
    cout << "Test 3: CTRU-KEM - Detailed Performance" << endl;
    cout << "========================================" << endl;

    ofstream csv("performance_ctru_kem_detailed.csv");
    csv << "operation,iteration,time_ms\n";

    int iterations = 100;

    // 密钥生成
    vector<double> keygen_times;
    vector<pair<vector<uint8_t>, vector<uint8_t>>> keypairs;

    cout << "\nKey Generation (" << iterations << " iterations)..." << endl;
    for (int i = 0; i < iterations; i++) {
        auto start = high_resolution_clock::now();
        auto kp = CTRU_KEM::keygen();
        auto end = high_resolution_clock::now();

        double time_ms = duration_cast<nanoseconds>(end - start).count() / 1000000.0;
        keygen_times.push_back(time_ms);
        keypairs.push_back(kp);

        csv << "keygen," << i << "," << time_ms << "\n";

        if ((i+1) % 10 == 0) {
            cout << "  Progress: " << (i+1) << "/" << iterations << "\r" << flush;
        }
    }
    cout << endl;

    auto keygen_stats = calculateStats(keygen_times);
    cout << "  Mean:   " << fixed << setprecision(6) << keygen_stats.mean << " ms" << endl;
    cout << "  Median: " << keygen_stats.median << " ms" << endl;
    cout << "  StdDev: " << keygen_stats.stddev << " ms" << endl;

    // 封装
    auto [pk, sk] = keypairs[0];
    vector<double> encaps_times;
    vector<pair<vector<uint8_t>, vector<uint8_t>>> encaps_results;

    cout << "\nEncapsulation (" << iterations << " iterations)..." << endl;
    for (int i = 0; i < iterations; i++) {
        auto start = high_resolution_clock::now();
        auto result = CTRU_KEM::encaps(pk);
        auto end = high_resolution_clock::now();

        double time_ms = duration_cast<nanoseconds>(end - start).count() / 1000000.0;
        encaps_times.push_back(time_ms);
        encaps_results.push_back(result);

        csv << "encaps," << i << "," << time_ms << "\n";

        if ((i+1) % 10 == 0) {
            cout << "  Progress: " << (i+1) << "/" << iterations << "\r" << flush;
        }
    }
    cout << endl;

    auto encaps_stats = calculateStats(encaps_times);
    cout << "  Mean:   " << fixed << setprecision(6) << encaps_stats.mean << " ms" << endl;
    cout << "  Median: " << encaps_stats.median << " ms" << endl;
    cout << "  StdDev: " << encaps_stats.stddev << " ms" << endl;

    // 解封
    vector<double> decaps_times;

    cout << "\nDecapsulation (" << iterations << " iterations)..." << endl;
    for (int i = 0; i < iterations; i++) {
        auto [ct, ss1] = encaps_results[i];

        auto start = high_resolution_clock::now();
        auto ss2 = CTRU_KEM::decaps(sk, ct);
        auto end = high_resolution_clock::now();

        double time_ms = duration_cast<nanoseconds>(end - start).count() / 1000000.0;
        decaps_times.push_back(time_ms);

        csv << "decaps," << i << "," << time_ms << "\n";

        assert(ss1 == ss2);

        if ((i+1) % 10 == 0) {
            cout << "  Progress: " << (i+1) << "/" << iterations << "\r" << flush;
        }
    }
    cout << endl;

    auto decaps_stats = calculateStats(decaps_times);
    cout << "  Mean:   " << fixed << setprecision(6) << decaps_stats.mean << " ms" << endl;
    cout << "  Median: " << decaps_stats.median << " ms" << endl;
    cout << "  StdDev: " << decaps_stats.stddev << " ms" << endl;

    csv.close();
    cout << "\n✓ Data saved to: performance_ctru_kem_detailed.csv" << endl;
}

// 测试4: 端到端流程性能
void test_end_to_end_performance() {
    cout << "\n========================================" << endl;
    cout << "Test 4: End-to-End Performance" << endl;
    cout << "========================================" << endl;

    ofstream csv("performance_end_to_end.csv");
    csv << "iteration,keygen_ms,tag_gen_ms,encaps_ms,aead_enc_ms,total_enc_ms,decaps_ms,aead_dec_ms,total_dec_ms\n";

    int iterations = 50;

    cout << "\nRunning " << iterations << " complete encryption/decryption cycles..." << endl;

    for (int i = 0; i < iterations; i++) {
        // 1. 密钥生成
        auto t1 = high_resolution_clock::now();
        auto [pk, sk] = CTRU_KEM::keygen();
        auto t2 = high_resolution_clock::now();
        double keygen_time = duration_cast<nanoseconds>(t2 - t1).count() / 1000000.0;

        // 2. 追溯标签
        auto seed = random_data(32);
        uint32_t epoch = 100;
        vector<uint8_t> tag_input = {'T', 'A', 'G'};
        tag_input.push_back((epoch >> 24) & 0xFF);
        tag_input.push_back((epoch >> 16) & 0xFF);
        tag_input.push_back((epoch >> 8) & 0xFF);
        tag_input.push_back(epoch & 0xFF);

        auto t3 = high_resolution_clock::now();
        auto trace_tag = KMAC256::compute(seed, tag_input, 32, "TRACE");
        auto t4 = high_resolution_clock::now();
        double tag_time = duration_cast<nanoseconds>(t4 - t3).count() / 1000000.0;

        // 3. KEM封装
        auto t5 = high_resolution_clock::now();
        auto [c_kem, shared_secret] = CTRU_KEM::encaps(pk);
        auto t6 = high_resolution_clock::now();
        double encaps_time = duration_cast<nanoseconds>(t6 - t5).count() / 1000000.0;

        // 4. AEAD加密
        auto message = random_data(100);
        auto nonce = random_data(12);
        vector<uint8_t> aad = trace_tag;

        auto t7 = high_resolution_clock::now();
        auto c_aead = AEAD::encrypt(shared_secret, nonce, message, aad);
        auto t8 = high_resolution_clock::now();
        double aead_enc_time = duration_cast<nanoseconds>(t8 - t7).count() / 1000000.0;

        double total_enc = tag_time + encaps_time + aead_enc_time;

        // 5. KEM解封
        auto t9 = high_resolution_clock::now();
        auto recovered_ss = CTRU_KEM::decaps(sk, c_kem);
        auto t10 = high_resolution_clock::now();
        double decaps_time = duration_cast<nanoseconds>(t10 - t9).count() / 1000000.0;

        // 6. AEAD解密
        auto t11 = high_resolution_clock::now();
        auto recovered_msg = AEAD::decrypt(recovered_ss, nonce, c_aead, aad);
        auto t12 = high_resolution_clock::now();
        double aead_dec_time = duration_cast<nanoseconds>(t12 - t11).count() / 1000000.0;

        double total_dec = decaps_time + aead_dec_time;

        csv << i << "," << keygen_time << "," << tag_time << "," << encaps_time << ","
            << aead_enc_time << "," << total_enc << "," << decaps_time << ","
            << aead_dec_time << "," << total_dec << "\n";

        if ((i+1) % 10 == 0) {
            cout << "  Progress: " << (i+1) << "/" << iterations << "\r" << flush;
        }
    }
    cout << endl;

    csv.close();
    cout << "\n✓ Data saved to: performance_end_to_end.csv" << endl;
}

int main() {
    cout << "========================================" << endl;
    cout << "NTRU-VRSC: Detailed Performance Benchmark" << endl;
    cout << "For Paper Data Collection" << endl;
    cout << "========================================" << endl;

    srand(time(NULL));

    try {
        test_trace_tag_iterations();
        test_aead_message_sizes();
        test_ctru_kem_detailed();
        test_end_to_end_performance();

        cout << "\n========================================" << endl;
        cout << "All benchmark tests completed!" << endl;
        cout << "========================================" << endl;
        cout << "\nGenerated files:" << endl;
        cout << "  - performance_trace_tag_iterations.csv" << endl;
        cout << "  - performance_aead_message_sizes.csv" << endl;
        cout << "  - performance_ctru_kem_detailed.csv" << endl;
        cout << "  - performance_end_to_end.csv" << endl;

        return 0;
    }
    catch (const exception& e) {
        cerr << "\n✗ ERROR: " << e.what() << endl;
        return 1;
    }
}
