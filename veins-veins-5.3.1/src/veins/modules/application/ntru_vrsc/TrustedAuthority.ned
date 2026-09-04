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
// Provides key distribution and identity tracing services.
// TA can decrypt traceable tags to reveal sender identities
// while maintaining logs for accountability.
//
simple TrustedAuthority
{
    parameters:
        @class(veins::TrustedAuthority);
        @display("i=block/control");

        // NTRU parameters (must match vehicle settings)
        int ntruN = default(512);
        int ntruQ = default(12289);
        double ntruSigma = default(165.0);

        // Tracing configuration
        bool enableTracing = default(true);
        bool logTraces = default(true);
        string logFilename = default("trace_log.csv");

        // Statistics
        @signal[vehicleRegistered](type=long);
        @statistic[vehicleRegistered](title="Vehicles registered"; record=count,sum; interpolationmode=none);

        @signal[tracePerformed](type=long);
        @statistic[tracePerformed](title="Traces performed"; record=count,sum; interpolationmode=none);
}
