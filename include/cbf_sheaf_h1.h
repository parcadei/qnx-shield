/*
 * cbf_sheaf_h1.h — Cellular Sheaf H^1 Sensor-Spoofing Localizer on K_4
 *
 * Implements classical cellular sheaf cohomology and the cellular Sheaf Laplacian
 * (Hansen & Ghrist, "Toward a Spectral Theory of Cellular Sheaves", JACT 2019)
 * over the complete 4-sensor graph K_4 (4 vertices, 6 edges):
 *
 *   v = 0: Wheel Odometry stalk       x_0 = (x, y, vx, vy) in R^4
 *   v = 1: IMU-Integrated State stalk x_1 = (x, y, vx, vy) in R^4
 *   v = 2: LiDAR Obstacle Range stalk x_2 = (r, r_dot)     in R^2
 *   v = 3: External Tracker stalk     x_3 = (x, y, vx, vy) in R^4
 *
 * Kinematic restriction maps F_{v <= e} map each pair of incident sensor stalks
 * onto a shared whitened edge stalk F(e). The 0-cochain coboundary operator
 * delta^0 produces the exact Sheaf Laplacian energy:
 *
 *   E_{H^1}(x) = <x, L_F x> = ||delta^0 x||_2^2 = sum_{e in E(K_4)} ||delta^0_e(x)||_2^2
 *
 * A single Byzantine spoofed sensor v* corrupts its 3 incident edges while leaving
 * the opposite honest triangle K_3 (3 non-incident edges) consistent, enabling exact
 * algebraic localization via incident-edge coboundary residual scoring.
 *
 * Design invariants:
 *   - 0 B mutable global .data / .bss (pure stateless C99 functions)
 *   - Zero dynamic allocation (no malloc/calloc/realloc/free)
 *   - Fail-closed on non-finite inputs or multi-sensor corruption (no honest K_3 quorum)
 */
#ifndef QNX_SHIELD_CBF_SHEAF_H1_H
#define QNX_SHIELD_CBF_SHEAF_H1_H

#include <stdint.h>

#define CBF_SHEAF_NUM_SENSORS 4u
#define CBF_SHEAF_NUM_EDGES   6u

typedef enum {
    CBF_SENSOR_ODOM    = 0, /* Wheel odometry (x, y, vx, vy)            */
    CBF_SENSOR_IMU     = 1, /* IMU-integrated state (x, y, vx, vy)      */
    CBF_SENSOR_LIDAR   = 2, /* LiDAR range & range-rate (r, r_dot)      */
    CBF_SENSOR_TRACKER = 3, /* External tracker (x, y, vx, vy)          */
    CBF_SENSOR_NONE    = -1 /* No single sensor localized / nominal     */
} cbf_sheaf_sensor_id_t;

typedef enum {
    CBF_SHEAF_ACTION_NOMINAL           = 0, /* Consistent stalks; normal CBF margin     */
    CBF_SHEAF_ACTION_WIDEN_MARGIN      = 1, /* Single spoof localized; widen CBF margin */
    CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE = 2  /* Severe/multi-sensor/NaN fault; brake     */
} cbf_sheaf_action_t;

/* 4-sensor stalk snapshot + known reference obstacle/landmark kinematics */
typedef struct {
    /* v = 0: Wheel odometry stalk in R^4 */
    double odom_x;
    double odom_y;
    double odom_vx;
    double odom_vy;

    /* v = 1: IMU-integrated state stalk in R^4 */
    double imu_x;
    double imu_y;
    double imu_vx;
    double imu_vy;

    /* v = 2: LiDAR radial range & range-rate to reference obstacle in R^2 */
    double lidar_range;
    double lidar_range_rate;

    /* v = 3: External tracker stalk in R^4 */
    double trk_x;
    double trk_y;
    double trk_vx;
    double trk_vy;

    /* Known reference obstacle/landmark for kinematic restriction map h_obs(p, v) */
    double obs_x;
    double obs_y;
    double obs_vx;
    double obs_vy;
} cbf_sheaf_obs_t;

/* Calibration & decision thresholds (caller-owned, 0 globals) */
typedef struct {
    /* Pairwise whitening standard deviations for restriction maps */
    double sigma_pos_m;       /* position disagreement std-dev (m)        */
    double sigma_vel_mps;     /* velocity disagreement std-dev (m/s)      */
    double sigma_range_m;     /* LiDAR range disagreement std-dev (m)     */
    double sigma_rrate_mps;   /* LiDAR range-rate disagreement std-dev    */

    /* Decision thresholds on E_{H^1} = ||delta^0 x||_2^2 */
    double warn_energy_thresh;       /* E_{H^1} >= warn  -> spoof detected / widen margin */
    double brake_energy_thresh;      /* E_{H^1} >= brake -> fail-closed brake             */
    double opp_triangle_quorum_max;  /* max opposite-K_3 mean-sq residual for single spoof*/

    /* Dynamic CBF safety margin widening law: delta_m = min(max_widen, gain * sqrt(E)) */
    double margin_widen_gain;
    double margin_widen_max_m;
} cbf_sheaf_cfg_t;

/* Exact Sheaf Laplacian evaluation & localization output */
typedef struct {
    double   sheaf_energy_h1;                       /* Exact E_{H^1} = ||delta^0 x||_2^2 */
    double   edge_energy[CBF_SHEAF_NUM_EDGES];      /* ||delta^0_e(x)||_2^2 per edge     */
    double   edge_mean_sq[CBF_SHEAF_NUM_EDGES];     /* ||delta^0_e(x)||_2^2 / dim(F(e))  */
    double   vertex_incident_score[CBF_SHEAF_NUM_SENSORS]; /* sum_{e ni v} edge_mean_sq  */
    double   vertex_opposite_score[CBF_SHEAF_NUM_SENSORS]; /* sum_{e !ni v} edge_mean_sq */
    double   localization_margin;                   /* best - second_best incident score */
    double   recommended_margin_delta_m;            /* extra CBF clearance to add (m)    */
    int32_t  localized_sensor;                      /* cbf_sheaf_sensor_id_t (0..3 or -1)*/
    uint32_t spoof_detected;                        /* 1 if E_{H^1} >= warn or non-finite*/
    uint32_t multi_sensor_fault;                    /* 1 if opposite K_3 lacks quorum    */
    uint32_t nonfinite_fault;                       /* 1 if any input was NaN/Inf        */
    uint32_t action;                                /* cbf_sheaf_action_t                */
} cbf_sheaf_result_t;

/* Initialize configuration with physically calibrated defaults (0 globals). */
void cbf_sheaf_default_cfg(cbf_sheaf_cfg_t *cfg);

/*
 * Evaluate cellular Sheaf Laplacian energy E_{H^1} = ||delta^0 x||_2^2 over K_4,
 * localize any single Byzantine spoofed sensor, and compute recommended safety action.
 * Returns 0 on normal finite evaluation, -1 on null pointer or non-finite input fault.
 */
int cbf_sheaf_eval(
    const cbf_sheaf_cfg_t *cfg,
    const cbf_sheaf_obs_t *obs,
    cbf_sheaf_result_t    *out
);

#endif /* QNX_SHIELD_CBF_SHEAF_H1_H */
