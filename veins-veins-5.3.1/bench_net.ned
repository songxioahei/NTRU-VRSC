package org.car2x.veins.modules.crypto.ntru_vrsc;
network BenchmarkNetwork {
    submodules:
        bench: NtruVrscBenchmark { @display("p=100,100"); }
}
