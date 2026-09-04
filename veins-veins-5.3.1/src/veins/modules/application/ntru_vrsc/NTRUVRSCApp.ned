//
// NTRU-VRSC Application Module Definition
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

package org.car2x.veins.modules.application.ntru_vrsc;

import org.car2x.veins.modules.application.ieee80211p.DemoBaseApplLayer;

//
// NTRU-VRSC安全通信应用层
//
// 实现基于NTRU的后量子安全车联网通信
//
simple NTRUVRSCApp extends DemoBaseApplLayer
{
    parameters:
        @class(veins::NTRUVRSCApp);

        // 统计信号
        @signal[signcryptTime](type=simtime_t);
        @signal[unsigncryptTime](type=simtime_t);
        @signal[beaconSent](type=long);
        @signal[beaconReceived](type=long);
        @signal[verificationSuccess](type=long);
        @signal[verificationFailed](type=long);

        // 统计记录
        @statistic[signcryptTime](title="Signcrypt Time"; source=signcryptTime; record=vector,stats; interpolationmode=none);
        @statistic[unsigncryptTime](title="Unsigncrypt Time"; source=unsigncryptTime; record=vector,stats; interpolationmode=none);
        @statistic[beaconSent](title="Beacons Sent"; source=beaconSent; record=count,sum; interpolationmode=none);
        @statistic[beaconReceived](title="Beacons Received"; source=beaconReceived; record=count,sum; interpolationmode=none);
        @statistic[verificationSuccess](title="Verification Success"; source=verificationSuccess; record=count,sum; interpolationmode=none);
        @statistic[verificationFailed](title="Verification Failed"; source=verificationFailed; record=count,sum; interpolationmode=none);
}
