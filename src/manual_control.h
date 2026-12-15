/* Body-frame driver at plant rate. Outputs are requests, never corrections
 * to position or velocity after the safety filter. Yaw is measured from +Y
 * towards +X (left in the chase view). */
#ifndef MANUAL_CONTROL_H
#define MANUAL_CONTROL_H
#include "shield_protocol.h"
#include <math.h>

typedef struct {
    double throttle, turn, move, strafe, lift;
    int boost;
} pilot_input_t;

typedef struct {
    double heading, rack, delta, yaw_rate;
} driver_t;

static inline double symmetric_limit(double x, double limit) {
    return fmin(limit, fmax(-limit, x));
}

/* Track the actual trajectory, including shield interventions. Choose the
 * nearest of the two rolling directions so braking/reverse never flips the
 * camera. Keep the last bearing at standstill. */
static inline void align_rover(driver_t *d, double vx, double vy) {
    if (hypot(vx, vy) < 0.01) return;
    double sign = vx*sin(d->heading) + vy*cos(d->heading) < 0 ? -1 : 1;
    d->heading = atan2(sign*vx, sign*vy);
}

static inline void rover_input(driver_t *d, pilot_input_t in, double dt,
                               double vx, double vy, double wx, double wy,
                               double grip, double *ax, double *ay) {
    const double wheelbase = 1.8; /* effective wheelbase in deck metres */
    double fx = sin(d->heading), fy = cos(d->heading);
    double v = vx*fx + vy*fy;
    double slip = vx*fy - vy*fx;
    double speed = fabs(v);
    double pedal = in.throttle;
    int braking = pedal*v < -1e-6;

    /* First-order rack with faster spring return. Limit curvature before
     * allocating thrust; reserve longitudinal grip even at full lock. */
    d->rack += (0.42*in.turn - d->rack) * (1 - exp(-(in.turn ? 6.5 : 14)*dt));
    double curvature = tan(d->rack) / wheelbase;
    double corner = (braking ? 0.48 : 0.76)*grip;
    double load = v*v*tan(0.42) / (wheelbase*corner);
    curvature /= sqrt(1 + load*load);
    d->delta = atan(wheelbase*curvature);
    d->yaw_rate = v*curvature;
    double lateral = v*d->yaw_rate;
    double budget = sqrt(fmax(0, grip*grip - lateral*lateral));

    double thrust;
    if (!pedal) {
        double drag = 1.85 + 0.016*v*v;
        thrust = -symmetric_limit(v/dt, drag);
    } else if (braking) {
        /* Stop on a tick boundary before engaging the opposite gear. */
        thrust = -symmetric_limit(v/dt, fmin(11.6, 8.5 + 0.34*speed));
    } else {
        double target = pedal > 0 ? (in.boost ? 14.5 : 8.5) : 6.5;
        double motor = pedal > 0 ? (in.boost ? 10.2 : 6.8) - 0.014*v*v : 6.8;
        thrust = pedal*fmin(motor, 5*(target-speed));
    }
    /* Rotate the next signed speed rather than adding energy on turns. */
    thrust = symmetric_limit(thrust, budget);
    double next = v + thrust*dt, angle = d->yaw_rate*dt;
    thrust = (next*cos(angle) - v)/dt;
    lateral = (next*sin(angle) - slip)/dt;
    *ax = fx*thrust + fy*lateral - wx;
    *ay = fy*thrust - fx*lateral - wy;
    double scale = grip / fmax(grip, hypot(*ax, *ay));
    *ax *= scale;
    *ay *= scale;
}

static inline void drone_input(driver_t *d, pilot_input_t in, double dt,
                               double vx, double vy, double z, double vz,
                               double *ax, double *ay, double *az) {
    double fx = sin(d->heading), fy = cos(d->heading);
    double v = vx*fx + vy*fy, u = vx*fy - vy*fx;
    double speed = hypot(v, u);
    /* Reserve forward thrust while banking at sprint speed. */
    double authority = fmin(1.65, 12.5/fmax(1, speed));
    d->yaw_rate += (in.turn*authority - d->yaw_rate)*(1 - exp(-10*dt));
    d->yaw_rate = symmetric_limit(d->yaw_rate, authority);
    double pace = in.boost ? 14.5 : 7.5;
    double forward = in.throttle*pace, across = 0;
    if (in.move || in.strafe) {
        pace /= fmax(1, hypot(in.move, in.strafe));
        forward = in.move*pace;
        across = in.strafe*pace;
    }
    double gain = (in.throttle || in.move || in.strafe) ? 4.5 : 2.6;
    /* Rotating-frame feed-forward plus velocity feedback. Allocate lateral
     * thrust before clipping the longitudinal speed error, not afterwards. */
    double side = gain*(across-u) + v*d->yaw_rate;
    double thrust = gain*(forward-v) - u*d->yaw_rate;
    const double limit = SHIELD_FLIGHT_ACCEL;
    if (in.strafe || in.move) {
        double scale = limit / fmax(limit, hypot(thrust, side));
        thrust *= scale;
        side *= scale;
    } else {
        side = symmetric_limit(side, 12.5);
        thrust = symmetric_limit(thrust, sqrt(limit*limit - side*side));
    }
    *ax = fx*thrust + fy*side;
    *ay = fy*thrust - fx*side;
    double room = in.lift > 0 ? SHIELD_ARENA_Z_MAX - z : z - SHIELD_ARENA_Z_MIN;
    double climb = in.lift*fmin(in.boost ? 10.5 : 5.5, sqrt(16*fmax(0, room - 0.08)));
    *az = symmetric_limit(6*(climb-vz), SHIELD_CLIMB_ACCEL);
    double yaw = d->heading + d->yaw_rate*dt;
    d->heading = atan2(sin(yaw), cos(yaw));
}
#endif
