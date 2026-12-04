//
// NTRU-VRSC: TrustedAuthority NED definition
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

package org.car2x.veins.modules.application.ntru_vrsc;

//
// Trusted Authority (TA) module for NTRU-VRSC
//
// Holds the master secret key (msk), issues per-vehicle tracing seeds
// seed_k = KMAC(msk, "SEED" || id), and traces senders by exhaustively
// comparing T = KMAC(seed_k, "TAG" || epoch) against the received tag.
//
simple TrustedAuthority
{
    parameters:
        @class(veins::TrustedAuthority);
        @display("i=block/control");

        // Tracing / audit configuration (matches TrustedAuthorityV2)
        bool enableAuditLog = default(true);
        string auditLogFile = default("trace_log.csv");
        int epochDuration = default(300);   // epoch length in seconds
        int version = default(1);           // suite/version identifier v

        // Statistics
        @signal[traceRequest](type=long);
        @signal[traceSuccess](type=long);
        @signal[traceFailure](type=long);
        @signal[traceTime](type=double);

        @statistic[traceRequest](title="Trace requests"; source=traceRequest; record=count; interpolationmode=none);
        @statistic[traceSuccess](title="Trace successes"; source=traceSuccess; record=count; interpolationmode=none);
        @statistic[traceFailure](title="Trace failures"; source=traceFailure; record=count; interpolationmode=none);
        @statistic[traceTime](title="Trace time"; source=traceTime; record=stats,vector; interpolationmode=none);
}
