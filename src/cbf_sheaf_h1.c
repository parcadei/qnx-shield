/*
 * cbf_sheaf_h1.c — Cellular Sheaf H^1 Sensor-Spoofing Localizer on K_4
 *
 * Pure C99, 0 B mutable .data / .bss, zero heap allocations.
 * Mathematical basis: Hansen & Ghrist (2019), cellular Sheaf Laplacian
 * E_{H^1}(x) = ||delta^0 x||_2^2 on the complete 4-sensor graph K_4.
 */
#include "cbf_sheaf_h1.h"

#include <math.h>
#include <stddef.h>

/*
 * Edge ordering of K_4:
 *   e = 0: (0: ODOM,    1: IMU)     dim F(e) = 4
 *   e = 1: (0: ODOM,    3: TRACKER) dim F(e) = 4
 *   e = 2: (1: IMU,     3: TRACKER) dim F(e) = 4
 *   e = 3: (0: ODOM,    2: LIDAR)   dim F(e) = 2
 *   e = 4: (1: IMU,     2: LIDAR)   dim F(e) = 2
 *   e = 5: (3: TRACKER, 2: LIDAR)   dim F(e) = 2
 */

static int sheaf_finite4(double a, double b, double c, double d) {
    return isfinite(a) && isfinite(b) && isfinite(c) && isfinite(d);
}

static int sheaf_finite2(double a, double b) {
    return isfinite(a) && isfinite(b);
}

static double sheaf_state_edge_energy(
    double ax, double ay, double avx, double avy,
    double bx, double by, double bvx, double bvy,
    double inv_sig_p, double inv_sig_v
) {
    double dx  = (ax  - bx)  * inv_sig_p;
    double dy  = (ay  - by)  * inv_sig_p;
    double dvx = (avx - bvx) * inv_sig_v;
    double dvy = (avy - bvy) * inv_sig_v;
    return dx * dx + dy * dy + dvx * dvx + dvy * dvy;
}

/*
 * Kinematic restriction map from a 4D Cartesian state stalk (x, y, vx, vy)
 * to the 2D LiDAR range/range-rate stalk (r, r_dot) relative to reference obstacle.
 */
static double sheaf_lidar_edge_energy(
    double sx, double sy, double svx, double svy,
    double obs_x, double obs_y, double obs_vx, double obs_vy,
    double lidar_r, double lidar_rdot,
    double inv_sig_r, double inv_sig_rdot
) {
    double rx = sx - obs_x;
    double ry = sy - obs_y;
    double r  = sqrt(rx * rx + ry * ry);
    double r_safe = (r > 1e-9) ? r : 1e-9;
    double rdot_pred = (rx * (svx - obs_vx) + ry * (svy - obs_vy)) / r_safe;

    double dr    = (r - lidar_r) * inv_sig_r;
    double drdot = (rdot_pred - lidar_rdot) * inv_sig_rdot;
    return dr * dr + drdot * drdot;
}

void cbf_sheaf_default_cfg(cbf_sheaf_cfg_t *cfg) {
    if (cfg == NULL) {
        return;
    }
    /*
     * Pairwise disagreement std-devs for typical mobile-robot sensors:
     *   sigma_pos   = sqrt(2) * 0.025 m  ~= 0.035 m
     *   sigma_vel   = sqrt(2) * 0.035 m/s ~= 0.050 m/s
     *   sigma_range = 0.035 m
     *   sigma_rrate = 0.050 m/s
     */
    cfg->sigma_pos_m             = 0.035;
    cfg->sigma_vel_mps           = 0.050;
    cfg->sigma_range_m           = 0.035;
    cfg->sigma_rrate_mps         = 0.050;

    /*
     * Under nominal Gaussian noise, E_{H^1} has mean ~ 18 (18 whitened DoF,
     * correlated across the 6 edges of K_4) with 99.9%+ quantile below 48.0.
     * Single-sensor spoofs of >= 0.25 m or >= 0.35 m/s yield E_{H^1} >> 100.
     */
    cfg->warn_energy_thresh      = 54.0;
    cfg->brake_energy_thresh     = 450.0;
    cfg->opp_triangle_quorum_max = 18.0;

    cfg->margin_widen_gain       = 0.035;
    cfg->margin_widen_max_m      = 0.60;
}

int cbf_sheaf_eval(
    const cbf_sheaf_cfg_t *cfg,
    const cbf_sheaf_obs_t *obs,
    cbf_sheaf_result_t    *out
) {
    uint32_t i;
    int finite_s[CBF_SHEAF_NUM_SENSORS];
    int finite_obs;
    uint32_t bad_sensors = 0u;
    int32_t single_bad_sensor = CBF_SENSOR_NONE;

    if (out == NULL) {
        return -1;
    }

    /* Deterministic zero-init of output structure */
    out->sheaf_energy_h1            = 0.0;
    out->localization_margin        = 0.0;
    out->recommended_margin_delta_m = 0.0;
    out->localized_sensor           = CBF_SENSOR_NONE;
    out->spoof_detected             = 0u;
    out->multi_sensor_fault         = 0u;
    out->nonfinite_fault            = 0u;
    out->action                     = CBF_SHEAF_ACTION_NOMINAL;
    for (i = 0u; i < CBF_SHEAF_NUM_EDGES; ++i) {
        out->edge_energy[i]  = 0.0;
        out->edge_mean_sq[i] = 0.0;
    }
    for (i = 0u; i < CBF_SHEAF_NUM_SENSORS; ++i) {
        out->vertex_incident_score[i] = 0.0;
        out->vertex_opposite_score[i] = 0.0;
    }

    if (cfg == NULL || obs == NULL) {
        out->nonfinite_fault            = 1u;
        out->spoof_detected             = 1u;
        out->multi_sensor_fault         = 1u;
        out->action                     = CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE;
        out->recommended_margin_delta_m = 0.60;
        return -1;
    }

    /* Validate config sigmas and thresholds are finite and positive */
    if (!isfinite(cfg->sigma_pos_m) || cfg->sigma_pos_m <= 1e-12 ||
        !isfinite(cfg->sigma_vel_mps) || cfg->sigma_vel_mps <= 1e-12 ||
        !isfinite(cfg->sigma_range_m) || cfg->sigma_range_m <= 1e-12 ||
        !isfinite(cfg->sigma_rrate_mps) || cfg->sigma_rrate_mps <= 1e-12 ||
        !isfinite(cfg->warn_energy_thresh) || cfg->warn_energy_thresh <= 0.0 ||
        !isfinite(cfg->brake_energy_thresh) || cfg->brake_energy_thresh < cfg->warn_energy_thresh ||
        !isfinite(cfg->opp_triangle_quorum_max) || cfg->opp_triangle_quorum_max <= 0.0 ||
        !isfinite(cfg->margin_widen_gain) || cfg->margin_widen_gain < 0.0 ||
        !isfinite(cfg->margin_widen_max_m) || cfg->margin_widen_max_m < 0.0) {
        out->nonfinite_fault            = 1u;
        out->spoof_detected             = 1u;
        out->multi_sensor_fault         = 1u;
        out->action                     = CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE;
        out->recommended_margin_delta_m = 0.60;
        return -1;
    }

    /* Per-stalk finiteness check (fail-closed on NaN/Inf) */
    finite_s[CBF_SENSOR_ODOM]    = sheaf_finite4(obs->odom_x, obs->odom_y, obs->odom_vx, obs->odom_vy);
    finite_s[CBF_SENSOR_IMU]     = sheaf_finite4(obs->imu_x, obs->imu_y, obs->imu_vx, obs->imu_vy);
    finite_s[CBF_SENSOR_LIDAR]   = sheaf_finite2(obs->lidar_range, obs->lidar_range_rate);
    finite_s[CBF_SENSOR_TRACKER] = sheaf_finite4(obs->trk_x, obs->trk_y, obs->trk_vx, obs->trk_vy);
    finite_obs                   = sheaf_finite4(obs->obs_x, obs->obs_y, obs->obs_vx, obs->obs_vy);

    for (i = 0u; i < CBF_SHEAF_NUM_SENSORS; ++i) {
        if (!finite_s[i]) {
            bad_sensors++;
            single_bad_sensor = (int32_t)i;
        }
    }

    if (!finite_obs || bad_sensors > 0u) {
        out->nonfinite_fault            = 1u;
        out->spoof_detected             = 1u;
        out->sheaf_energy_h1            = 1e9;
        out->action                     = CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE;
        out->recommended_margin_delta_m = cfg->margin_widen_max_m;
        if (finite_obs && bad_sensors == 1u) {
            out->localized_sensor = single_bad_sensor;
        } else {
            out->multi_sensor_fault = 1u;
            out->localized_sensor   = CBF_SENSOR_NONE;
        }
        return -1;
    }

    double inv_p = 1.0 / cfg->sigma_pos_m;
    double inv_v = 1.0 / cfg->sigma_vel_mps;
    double inv_r = 1.0 / cfg->sigma_range_m;
    double inv_rd = 1.0 / cfg->sigma_rrate_mps;

    /* 1. Compute exact coboundary squared norms ||delta^0_e(x)||_2^2 for all 6 edges of K_4 */
    out->edge_energy[0] = sheaf_state_edge_energy(
        obs->odom_x, obs->odom_y, obs->odom_vx, obs->odom_vy,
        obs->imu_x,  obs->imu_y,  obs->imu_vx,  obs->imu_vy,
        inv_p, inv_v);

    out->edge_energy[1] = sheaf_state_edge_energy(
        obs->odom_x, obs->odom_y, obs->odom_vx, obs->odom_vy,
        obs->trk_x,  obs->trk_y,  obs->trk_vx,  obs->trk_vy,
        inv_p, inv_v);

    out->edge_energy[2] = sheaf_state_edge_energy(
        obs->imu_x, obs->imu_y, obs->imu_vx, obs->imu_vy,
        obs->trk_x, obs->trk_y, obs->trk_vx, obs->trk_vy,
        inv_p, inv_v);

    out->edge_energy[3] = sheaf_lidar_edge_energy(
        obs->odom_x, obs->odom_y, obs->odom_vx, obs->odom_vy,
        obs->obs_x, obs->obs_y, obs->obs_vx, obs->obs_vy,
        obs->lidar_range, obs->lidar_range_rate,
        inv_r, inv_rd);

    out->edge_energy[4] = sheaf_lidar_edge_energy(
        obs->imu_x, obs->imu_y, obs->imu_vx, obs->imu_vy,
        obs->obs_x, obs->obs_y, obs->obs_vx, obs->obs_vy,
        obs->lidar_range, obs->lidar_range_rate,
        inv_r, inv_rd);

    out->edge_energy[5] = sheaf_lidar_edge_energy(
        obs->trk_x, obs->trk_y, obs->trk_vx, obs->trk_vy,
        obs->obs_x, obs->obs_y, obs->obs_vx, obs->obs_vy,
        obs->lidar_range, obs->lidar_range_rate,
        inv_r, inv_rd);

    /* Dimension-normalized per-edge mean-square residuals (unit variance under H_0) */
    out->edge_mean_sq[0] = out->edge_energy[0] * 0.25; /* dim = 4 */
    out->edge_mean_sq[1] = out->edge_energy[1] * 0.25; /* dim = 4 */
    out->edge_mean_sq[2] = out->edge_energy[2] * 0.25; /* dim = 4 */
    out->edge_mean_sq[3] = out->edge_energy[3] * 0.50; /* dim = 2 */
    out->edge_mean_sq[4] = out->edge_energy[4] * 0.50; /* dim = 2 */
    out->edge_mean_sq[5] = out->edge_energy[5] * 0.50; /* dim = 2 */

    /* Exact cellular Sheaf Laplacian energy: E_{H^1} = ||delta^0 x||_2^2 */
    double total_e = out->edge_energy[0] + out->edge_energy[1] + out->edge_energy[2]
                   + out->edge_energy[3] + out->edge_energy[4] + out->edge_energy[5];
    if (!isfinite(total_e)) {
        out->nonfinite_fault            = 1u;
        out->spoof_detected             = 1u;
        out->multi_sensor_fault         = 1u;
        out->sheaf_energy_h1            = 1e9;
        out->action                     = CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE;
        out->recommended_margin_delta_m = cfg->margin_widen_max_m;
        return -1;
    }
    out->sheaf_energy_h1 = total_e;

    /*
     * 2. Incident-edge vs opposite-triangle (K_3) coboundary residual scores:
     *   v = 0 (ODOM):    incident = {e0, e1, e3}, opposite = {e2, e4, e5}
     *   v = 1 (IMU):     incident = {e0, e2, e4}, opposite = {e1, e3, e5}
     *   v = 2 (LIDAR):   incident = {e3, e4, e5}, opposite = {e0, e1, e2}
     *   v = 3 (TRACKER): incident = {e1, e2, e5}, opposite = {e0, e3, e4}
     */
    out->vertex_incident_score[CBF_SENSOR_ODOM]    = out->edge_mean_sq[0] + out->edge_mean_sq[1] + out->edge_mean_sq[3];
    out->vertex_opposite_score[CBF_SENSOR_ODOM]    = out->edge_mean_sq[2] + out->edge_mean_sq[4] + out->edge_mean_sq[5];

    out->vertex_incident_score[CBF_SENSOR_IMU]     = out->edge_mean_sq[0] + out->edge_mean_sq[2] + out->edge_mean_sq[4];
    out->vertex_opposite_score[CBF_SENSOR_IMU]     = out->edge_mean_sq[1] + out->edge_mean_sq[3] + out->edge_mean_sq[5];

    out->vertex_incident_score[CBF_SENSOR_LIDAR]   = out->edge_mean_sq[3] + out->edge_mean_sq[4] + out->edge_mean_sq[5];
    out->vertex_opposite_score[CBF_SENSOR_LIDAR]   = out->edge_mean_sq[0] + out->edge_mean_sq[1] + out->edge_mean_sq[2];

    out->vertex_incident_score[CBF_SENSOR_TRACKER] = out->edge_mean_sq[1] + out->edge_mean_sq[2] + out->edge_mean_sq[5];
    out->vertex_opposite_score[CBF_SENSOR_TRACKER] = out->edge_mean_sq[0] + out->edge_mean_sq[3] + out->edge_mean_sq[4];

    /* 3. Find argmax incident-edge score and runner-up margin */
    int32_t best_v = 0;
    double best_score = out->vertex_incident_score[0];
    double second_score = -1.0;

    for (i = 1u; i < CBF_SHEAF_NUM_SENSORS; ++i) {
        double sc = out->vertex_incident_score[i];
        if (sc > best_score) {
            second_score = best_score;
            best_score   = sc;
            best_v       = (int32_t)i;
        } else if (sc > second_score) {
            second_score = sc;
        }
    }
    out->localization_margin = (second_score >= 0.0) ? (best_score - second_score) : best_score;

    /* 4. Decision & safety action recommendation */
    if (total_e >= cfg->warn_energy_thresh) {
        out->spoof_detected   = 1u;
        out->localized_sensor = best_v;

        /* Check whether the remaining 3 sensors form a consistent honest K_3 quorum */
        double opp_score = out->vertex_opposite_score[best_v];
        if (opp_score > cfg->opp_triangle_quorum_max) {
            out->multi_sensor_fault = 1u;
        }

        double widen = cfg->margin_widen_gain * sqrt(total_e);
        if (widen > cfg->margin_widen_max_m) {
            widen = cfg->margin_widen_max_m;
        }
        out->recommended_margin_delta_m = widen;

        if (total_e >= cfg->brake_energy_thresh || out->multi_sensor_fault) {
            out->action = CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE;
        } else {
            out->action = CBF_SHEAF_ACTION_WIDEN_MARGIN;
        }
    } else {
        out->spoof_detected             = 0u;
        out->localized_sensor           = CBF_SENSOR_NONE;
        out->recommended_margin_delta_m = 0.0;
        out->action                     = CBF_SHEAF_ACTION_NOMINAL;
    }

    return 0;
}
