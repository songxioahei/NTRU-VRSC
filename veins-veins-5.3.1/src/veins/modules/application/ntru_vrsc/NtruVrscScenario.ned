//
// NTRU-VRSC: scenario with the Trusted Authority module
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

package org.car2x.veins.modules.application.ntru_vrsc;

import org.car2x.veins.nodes.RSU;
import org.car2x.veins.nodes.Scenario;
import org.car2x.veins.nodes.TrafficLight;

network NtruVrscScenario extends Scenario
{
    submodules:
        rsu[1]: RSU {
            @display("p=150,140;i=veins/sign/yellowdiamond;is=vs");
        }

        tls[0]: TrafficLight {
        }

        // Trusted Authority: key registration / seed_k issuance / tracing.
        ta: TrustedAuthority {
            @display("p=60,60;i=block/control");
        }
}
