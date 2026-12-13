"""Explicit test suite aliases for the verification registry runner."""

import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]

# These suites also import sibling fixtures when run via spec_from_file_location.
sys.path.insert(0, str(ROOT / 'scripts/aes-gcm'))
sys.path.insert(0, str(ROOT / 'scripts/aes'))

# Include fail-closed runner tests in the normal registry regression suite.
gcm_archive_spec = importlib.util.spec_from_file_location('gcm_archive_tests', ROOT / 'scripts/aes-gcm/test-packaged-api.py')
gcm_archive_tests = importlib.util.module_from_spec(gcm_archive_spec)
gcm_archive_spec.loader.exec_module(gcm_archive_tests)
GcmArchiveTests = gcm_archive_tests.ArchiveTests

gcmvs_spec = importlib.util.spec_from_file_location('gcmvs_tests', ROOT / 'scripts/aes-gcm/test-gcmvs.py')
gcmvs_tests = importlib.util.module_from_spec(gcmvs_spec)
gcmvs_spec.loader.exec_module(gcmvs_tests)
GcmvsTests = gcmvs_tests.GcmvsTests

aes_spec = importlib.util.spec_from_file_location('aes_runner_tests', ROOT / 'scripts/aes/test-aes-runners.py')
aes_runner_tests = importlib.util.module_from_spec(aes_spec)
aes_spec.loader.exec_module(aes_runner_tests)
AesApiRunnerTests = aes_runner_tests.ApiTests
AesKaniRunnerTests = aes_runner_tests.KaniTests
AesMutationTests = aes_runner_tests.MutationTests
AesOwnerCodegenTests = aes_runner_tests.OwnerCodegenTests
AesOperationCodegenTests = aes_runner_tests.OperationCodegenTests

wide_operation_spec = importlib.util.spec_from_file_location('aes_wide_operation_tests', ROOT / 'scripts/aes/test-aes-wide-operation-cleanup.py')
wide_operation_tests = importlib.util.module_from_spec(wide_operation_spec)
wide_operation_spec.loader.exec_module(wide_operation_tests)
AesWideOperationCodegenTests = wide_operation_tests.WideOperationTests

aes_consumer_spec = importlib.util.spec_from_file_location('aes_consumer_tests', ROOT / 'scripts/aes/test-aes-consumer.py')
aes_consumer_tests = importlib.util.module_from_spec(aes_consumer_spec)
aes_consumer_spec.loader.exec_module(aes_consumer_tests)
AesConsumerTests = aes_consumer_tests.ConsumerTests

aes_packaged_spec = importlib.util.spec_from_file_location('aes_packaged_tests', ROOT / 'scripts/aes/test-aes-packaged.py')
aes_packaged_tests = importlib.util.module_from_spec(aes_packaged_spec)
aes_packaged_spec.loader.exec_module(aes_packaged_tests)
AesPackagedTests = aes_packaged_tests.PackagedTests

aes_avs_spec = importlib.util.spec_from_file_location('aes_avs_tests', ROOT / 'scripts/aes/test-aes-avs.py')
aes_avs_tests = importlib.util.module_from_spec(aes_avs_spec)
aes_avs_spec.loader.exec_module(aes_avs_tests)
AesAvsTests = aes_avs_tests.AvsTests

aes_kernel_spec = importlib.util.spec_from_file_location('aes_kernel_tests', ROOT / 'scripts/aes/test-aes-kernel-candidate.py')
aes_kernel_tests = importlib.util.module_from_spec(aes_kernel_spec)
aes_kernel_spec.loader.exec_module(aes_kernel_tests)
AesKernelCandidateTests = aes_kernel_tests.KernelCandidateTests

aes_expansion_spec = importlib.util.spec_from_file_location('aes_expansion_tests', ROOT / 'scripts/aes/test-aes-expansion-candidate.py')
aes_expansion_tests = importlib.util.module_from_spec(aes_expansion_spec)
aes_expansion_spec.loader.exec_module(aes_expansion_tests)
AesExpansionCandidateTests = aes_expansion_tests.ExpansionCandidateTests

aes_static_spec = importlib.util.spec_from_file_location('aes_static_tests', ROOT / 'scripts/aes/test-aes-static.py')
aes_static_tests = importlib.util.module_from_spec(aes_static_spec)
aes_static_spec.loader.exec_module(aes_static_tests)
AesStaticTests = aes_static_tests.StaticTests

aes_riscv_spec = importlib.util.spec_from_file_location('aes_riscv_tests', ROOT / 'scripts/aes/test-aes-riscv.py')
aes_riscv_tests = importlib.util.module_from_spec(aes_riscv_spec)
aes_riscv_spec.loader.exec_module(aes_riscv_tests)
AesRiscVTests = aes_riscv_tests.RiscVTests

aes_riscv_oracle_spec = importlib.util.spec_from_file_location('aes_riscv_oracle_tests', ROOT / 'scripts/aes/test-aes-riscv-oracle.py')
aes_riscv_oracle_tests = importlib.util.module_from_spec(aes_riscv_oracle_spec)
aes_riscv_oracle_spec.loader.exec_module(aes_riscv_oracle_tests)
AesRiscVOracleTests = aes_riscv_oracle_tests.RiscVOracleTests

aes_riscv_linked_spec = importlib.util.spec_from_file_location('aes_riscv_linked_tests', ROOT / 'scripts/aes/test-aes-riscv-linked.py')
aes_riscv_linked_tests = importlib.util.module_from_spec(aes_riscv_linked_spec)
aes_riscv_linked_spec.loader.exec_module(aes_riscv_linked_tests)
AesRiscVLinkedTests = aes_riscv_linked_tests.RiscVLinkedTests

aes_hosted_spec = importlib.util.spec_from_file_location('aes_hosted_tests', ROOT / 'scripts/aes/test-aes-hosted.py')
aes_hosted_tests = importlib.util.module_from_spec(aes_hosted_spec)
aes_hosted_spec.loader.exec_module(aes_hosted_tests)
AesHostedTests = aes_hosted_tests.HostedTests

aes_dit_spec = importlib.util.spec_from_file_location('aes_dit_tests', ROOT / 'scripts/aes/test-aes-dit.py')
aes_dit_tests = importlib.util.module_from_spec(aes_dit_spec)
aes_dit_spec.loader.exec_module(aes_dit_tests)
AesDitTests = aes_dit_tests.DitTests
aes_dit_linked_spec = importlib.util.spec_from_file_location('aes_dit_linked_tests', ROOT / 'scripts/aes/test-aes-dit-linked.py')
aes_dit_linked_tests = importlib.util.module_from_spec(aes_dit_linked_spec)
aes_dit_linked_spec.loader.exec_module(aes_dit_linked_tests)
AesDitLinkedTests = aes_dit_linked_tests.DitLinkedTests
aes_dit_finite_spec = importlib.util.spec_from_file_location('aes_dit_finite_tests', ROOT / 'scripts/aes/test-aes-dit-finite.py')
aes_dit_finite_tests = importlib.util.module_from_spec(aes_dit_finite_spec)
aes_dit_finite_spec.loader.exec_module(aes_dit_finite_tests)
AesDitFiniteTests = aes_dit_finite_tests.FiniteTests
aes_dit_finite_analysis_spec = importlib.util.spec_from_file_location('aes_dit_finite_analysis_tests', ROOT / 'scripts/aes/test-aes-dit-finite-analysis.py')
aes_dit_finite_analysis_tests = importlib.util.module_from_spec(aes_dit_finite_analysis_spec)
aes_dit_finite_analysis_spec.loader.exec_module(aes_dit_finite_analysis_tests)
AesDitFiniteAnalysisTests = aes_dit_finite_analysis_tests.FiniteAnalysisTests
aes_dit_sensitivity_spec = importlib.util.spec_from_file_location('aes_dit_sensitivity_tests', ROOT / 'scripts/aes/test-aes-dit-sensitivity.py')
aes_dit_sensitivity_tests = importlib.util.module_from_spec(aes_dit_sensitivity_spec)
aes_dit_sensitivity_spec.loader.exec_module(aes_dit_sensitivity_tests)
AesDitSensitivityTests = aes_dit_sensitivity_tests.DitSensitivityTests

aes_execution_api_spec = importlib.util.spec_from_file_location('aes_execution_api_tests', ROOT / 'scripts/aes/test-aes-execution-api.py')
aes_execution_api_tests = importlib.util.module_from_spec(aes_execution_api_spec)
aes_execution_api_spec.loader.exec_module(aes_execution_api_tests)
AesExecutionApiTests = aes_execution_api_tests.ExecutionApiTests

aes_campaign_spec = importlib.util.spec_from_file_location('aes_campaign_tests', ROOT / 'scripts/aes/test-aes-accelerated-campaigns.py')
aes_campaign_tests = importlib.util.module_from_spec(aes_campaign_spec)
aes_campaign_spec.loader.exec_module(aes_campaign_tests)
AesAcceleratedCampaignTests = aes_campaign_tests.AcceleratedCampaignTests

aes_accelerated_linked_spec = importlib.util.spec_from_file_location('aes_accelerated_linked_tests', ROOT / 'scripts/aes/test-aes-accelerated-linked.py')
aes_accelerated_linked_tests = importlib.util.module_from_spec(aes_accelerated_linked_spec)
aes_accelerated_linked_spec.loader.exec_module(aes_accelerated_linked_tests)
AesAcceleratedLinkedTests = aes_accelerated_linked_tests.AcceleratedLinkedTests
aes_apple_linked_spec = importlib.util.spec_from_file_location('aes_apple_linked_tests', ROOT / 'scripts/aes/test-aes-apple-linked-kernels.py')
aes_apple_linked_tests = importlib.util.module_from_spec(aes_apple_linked_spec)
aes_apple_linked_spec.loader.exec_module(aes_apple_linked_tests)
AesAppleLinkedTests = aes_apple_linked_tests.AppleKernelTests
aes_apple_cleanup_spec = importlib.util.spec_from_file_location('aes_apple_cleanup_tests', ROOT / 'scripts/aes/test-aes-apple-linked-cleanup.py')
aes_apple_cleanup_tests = importlib.util.module_from_spec(aes_apple_cleanup_spec)
aes_apple_cleanup_spec.loader.exec_module(aes_apple_cleanup_tests)
AesAppleCleanupTests = aes_apple_cleanup_tests.AppleCleanupTests
aes_apple_import_spec = importlib.util.spec_from_file_location('aes_apple_import_tests', ROOT / 'scripts/aes/test-aes-apple-unwind-import.py')
aes_apple_import_tests = importlib.util.module_from_spec(aes_apple_import_spec)
aes_apple_import_spec.loader.exec_module(aes_apple_import_tests)
AesAppleImportTests = aes_apple_import_tests.AppleImportTests
aes_apple_sessions_spec = importlib.util.spec_from_file_location('aes_apple_sessions_tests', ROOT / 'scripts/aes/test-aes-apple-linked-sessions.py')
aes_apple_sessions_tests = importlib.util.module_from_spec(aes_apple_sessions_spec)
aes_apple_sessions_spec.loader.exec_module(aes_apple_sessions_tests)
AesAppleSessionTests = aes_apple_sessions_tests.AppleSessionTests
aes_apple_constructors_spec = importlib.util.spec_from_file_location('aes_apple_constructors_tests', ROOT / 'scripts/aes/test-aes-apple-linked-constructors.py')
aes_apple_constructors_tests = importlib.util.module_from_spec(aes_apple_constructors_spec)
aes_apple_constructors_spec.loader.exec_module(aes_apple_constructors_tests)
AesAppleConstructorTests = aes_apple_constructors_tests.AppleConstructorTests
aes_apple_cached_spec = importlib.util.spec_from_file_location('aes_apple_cached_tests', ROOT / 'scripts/aes/test-aes-apple-linked-cached.py')
aes_apple_cached_tests = importlib.util.module_from_spec(aes_apple_cached_spec)
aes_apple_cached_spec.loader.exec_module(aes_apple_cached_tests)
AesAppleCachedTests = aes_apple_cached_tests.AppleCachedTests
aes_apple_ephemeral_public_spec = importlib.util.spec_from_file_location('aes_apple_ephemeral_public_tests', ROOT / 'scripts/aes/test-aes-apple-linked-ephemeral-public.py')
aes_apple_ephemeral_public_tests = importlib.util.module_from_spec(aes_apple_ephemeral_public_spec)
aes_apple_ephemeral_public_spec.loader.exec_module(aes_apple_ephemeral_public_tests)
AesAppleEphemeralPublicTests = aes_apple_ephemeral_public_tests.AppleEphemeralPublicTests
aes_apple_ephemeral_secret_spec = importlib.util.spec_from_file_location('aes_apple_ephemeral_secret_tests', ROOT / 'scripts/aes/test-aes-apple-linked-ephemeral-secret.py')
aes_apple_ephemeral_secret_tests = importlib.util.module_from_spec(aes_apple_ephemeral_secret_spec)
aes_apple_ephemeral_secret_spec.loader.exec_module(aes_apple_ephemeral_secret_tests)
AesAppleEphemeralSecretTests = aes_apple_ephemeral_secret_tests.AppleEphemeralSecretTests
aes_apple_startup_spec = importlib.util.spec_from_file_location('aes_apple_startup_tests', ROOT / 'scripts/aes/test-aes-apple-startup-static.py')
aes_apple_startup_tests = importlib.util.module_from_spec(aes_apple_startup_spec)
aes_apple_startup_spec.loader.exec_module(aes_apple_startup_tests)
AesAppleStaticStartupTests = aes_apple_startup_tests.AppleStaticStartupTests
aes_apple_hosted_startup_spec = importlib.util.spec_from_file_location('aes_apple_hosted_startup_tests', ROOT / 'scripts/aes/test-aes-apple-startup-hosted.py')
aes_apple_hosted_startup_tests = importlib.util.module_from_spec(aes_apple_hosted_startup_spec)
aes_apple_hosted_startup_spec.loader.exec_module(aes_apple_hosted_startup_tests)
AesAppleHostedStartupTests = aes_apple_hosted_startup_tests.AppleHostedStartupTests
aes_apple_control_spec = importlib.util.spec_from_file_location('aes_apple_control_tests', ROOT / 'scripts/aes/test-aes-apple-startup-controls.py')
aes_apple_control_tests = importlib.util.module_from_spec(aes_apple_control_spec)
aes_apple_control_spec.loader.exec_module(aes_apple_control_tests)
AesAppleStartupControlTests = aes_apple_control_tests.AppleStartupControlTests
aes_accelerated_expansion_spec = importlib.util.spec_from_file_location('aes_accelerated_expansion_tests', ROOT / 'scripts/aes/test-aes-accelerated-expansion.py')
aes_accelerated_expansion_tests = importlib.util.module_from_spec(aes_accelerated_expansion_spec)
aes_accelerated_expansion_spec.loader.exec_module(aes_accelerated_expansion_tests)
AesAcceleratedExpansionTests = aes_accelerated_expansion_tests.AcceleratedExpansionTests
aes_accelerated_public_spec = importlib.util.spec_from_file_location('aes_accelerated_public_tests', ROOT / 'scripts/aes/test-aes-accelerated-public.py')
aes_accelerated_public_tests = importlib.util.module_from_spec(aes_accelerated_public_spec)
aes_accelerated_public_spec.loader.exec_module(aes_accelerated_public_tests)
AesAcceleratedPublicTests = aes_accelerated_public_tests.AcceleratedPublicTests
aes_accelerated_secret_spec = importlib.util.spec_from_file_location('aes_accelerated_secret_tests', ROOT / 'scripts/aes/test-aes-accelerated-secret.py')
aes_accelerated_secret_tests = importlib.util.module_from_spec(aes_accelerated_secret_spec)
aes_accelerated_secret_spec.loader.exec_module(aes_accelerated_secret_tests)
AesAcceleratedSecretTests = aes_accelerated_secret_tests.AcceleratedSecretTests
aes_accelerated_ephemeral_spec = importlib.util.spec_from_file_location('aes_accelerated_ephemeral_tests', ROOT / 'scripts/aes/test-aes-accelerated-ephemeral.py')
aes_accelerated_ephemeral_tests = importlib.util.module_from_spec(aes_accelerated_ephemeral_spec)
aes_accelerated_ephemeral_spec.loader.exec_module(aes_accelerated_ephemeral_tests)
AesAcceleratedEphemeralTests = aes_accelerated_ephemeral_tests.AcceleratedEphemeralTests

aes_accelerated_sessions_spec = importlib.util.spec_from_file_location('aes_accelerated_sessions_tests', ROOT / 'scripts/aes/test-aes-accelerated-sessions.py')
aes_accelerated_sessions_tests = importlib.util.module_from_spec(aes_accelerated_sessions_spec)
aes_accelerated_sessions_spec.loader.exec_module(aes_accelerated_sessions_tests)
AesAcceleratedSessionTests = aes_accelerated_sessions_tests.AcceleratedSessionTests

aes_accelerated_ephemeral_public_spec = importlib.util.spec_from_file_location('aes_accelerated_ephemeral_public_tests', ROOT / 'scripts/aes/test-aes-accelerated-ephemeral-public.py')
aes_accelerated_ephemeral_public_tests = importlib.util.module_from_spec(aes_accelerated_ephemeral_public_spec)
aes_accelerated_ephemeral_public_spec.loader.exec_module(aes_accelerated_ephemeral_public_tests)
AesAcceleratedEphemeralPublicTests = aes_accelerated_ephemeral_public_tests.AcceleratedEphemeralPublicTests

aes_accelerated_lifecycle_spec = importlib.util.spec_from_file_location('aes_accelerated_lifecycle_tests', ROOT / 'scripts/aes/test-aes-accelerated-lifecycle.py')
aes_accelerated_lifecycle_tests = importlib.util.module_from_spec(aes_accelerated_lifecycle_spec)
aes_accelerated_lifecycle_spec.loader.exec_module(aes_accelerated_lifecycle_tests)
AesAcceleratedLifecycleTests = aes_accelerated_lifecycle_tests.AcceleratedLifecycleTests

aes_accelerated_arm_cleanup_spec = importlib.util.spec_from_file_location('aes_accelerated_arm_cleanup_tests', ROOT / 'scripts/aes/test-aes-accelerated-arm-cleanup.py')
aes_accelerated_arm_cleanup_tests = importlib.util.module_from_spec(aes_accelerated_arm_cleanup_spec)
aes_accelerated_arm_cleanup_spec.loader.exec_module(aes_accelerated_arm_cleanup_tests)
AesAcceleratedArmCleanupTests = aes_accelerated_arm_cleanup_tests.AcceleratedArmCleanupTests

aes_accelerated_arm_constructor_spec = importlib.util.spec_from_file_location('aes_accelerated_arm_constructor_tests', ROOT / 'scripts/aes/test-aes-accelerated-arm-constructors.py')
aes_accelerated_arm_constructor_tests = importlib.util.module_from_spec(aes_accelerated_arm_constructor_spec)
aes_accelerated_arm_constructor_spec.loader.exec_module(aes_accelerated_arm_constructor_tests)
AesAcceleratedArmConstructorTests = aes_accelerated_arm_constructor_tests.AcceleratedArmConstructorTests

aes_accelerated_arm_cached_spec = importlib.util.spec_from_file_location('aes_accelerated_arm_cached_tests', ROOT / 'scripts/aes/test-aes-accelerated-arm-cached.py')
aes_accelerated_arm_cached_tests = importlib.util.module_from_spec(aes_accelerated_arm_cached_spec)
aes_accelerated_arm_cached_spec.loader.exec_module(aes_accelerated_arm_cached_tests)
AesAcceleratedArmCachedTests = aes_accelerated_arm_cached_tests.AcceleratedArmCachedTests

aes_accelerated_arm_ephemeral_spec = importlib.util.spec_from_file_location('aes_accelerated_arm_ephemeral_tests', ROOT / 'scripts/aes/test-aes-accelerated-arm-ephemeral.py')
aes_accelerated_arm_ephemeral_tests = importlib.util.module_from_spec(aes_accelerated_arm_ephemeral_spec)
aes_accelerated_arm_ephemeral_spec.loader.exec_module(aes_accelerated_arm_ephemeral_tests)
AesAcceleratedArmEphemeralTests = aes_accelerated_arm_ephemeral_tests.AcceleratedArmEphemeralTests
aes_accelerated_arm_session_spec = importlib.util.spec_from_file_location('aes_accelerated_arm_session_tests', ROOT / 'scripts/aes/test-aes-accelerated-arm-sessions.py')
aes_accelerated_arm_session_tests = importlib.util.module_from_spec(aes_accelerated_arm_session_spec)
aes_accelerated_arm_session_spec.loader.exec_module(aes_accelerated_arm_session_tests)
AesAcceleratedArmSessionTests = aes_accelerated_arm_session_tests.AcceleratedArmSessionTests
aes_accelerated_startup_spec = importlib.util.spec_from_file_location('aes_accelerated_startup_tests', ROOT / 'scripts/aes/test-aes-accelerated-startup.py')
aes_accelerated_startup_tests = importlib.util.module_from_spec(aes_accelerated_startup_spec)
aes_accelerated_startup_spec.loader.exec_module(aes_accelerated_startup_tests)
AesAcceleratedStartupTests = aes_accelerated_startup_tests.AcceleratedStartupTests
aes_accelerated_hosted_startup_spec = importlib.util.spec_from_file_location('aes_accelerated_hosted_startup_tests', ROOT / 'scripts/aes/test-aes-accelerated-startup-hosted.py')
aes_accelerated_hosted_startup_tests = importlib.util.module_from_spec(aes_accelerated_hosted_startup_spec)
aes_accelerated_hosted_startup_spec.loader.exec_module(aes_accelerated_hosted_startup_tests)
AesAcceleratedHostedStartupTests = aes_accelerated_hosted_startup_tests.HostedStartupTests
aes_accelerated_x86_startup_spec = importlib.util.spec_from_file_location('aes_accelerated_x86_startup_tests', ROOT / 'scripts/aes/test-aes-accelerated-startup-x86.py')
aes_accelerated_x86_startup_tests = importlib.util.module_from_spec(aes_accelerated_x86_startup_spec)
aes_accelerated_x86_startup_spec.loader.exec_module(aes_accelerated_x86_startup_tests)
AesAcceleratedX86StartupTests = aes_accelerated_x86_startup_tests.X86StartupTests

aes_accelerated_sanitizer_spec = importlib.util.spec_from_file_location('aes_accelerated_sanitizer_tests', ROOT / 'scripts/aes/test-aes-accelerated-sanitizers.py')
aes_accelerated_sanitizer_tests = importlib.util.module_from_spec(aes_accelerated_sanitizer_spec)
aes_accelerated_sanitizer_spec.loader.exec_module(aes_accelerated_sanitizer_tests)
AesAcceleratedSanitizerTests = aes_accelerated_sanitizer_tests.AcceleratedSanitizerTests

aes_accelerated_no_std_spec = importlib.util.spec_from_file_location('aes_accelerated_no_std_tests', ROOT / 'scripts/aes/test-aes-accelerated-no-std.py')
aes_accelerated_no_std_tests = importlib.util.module_from_spec(aes_accelerated_no_std_spec)
aes_accelerated_no_std_spec.loader.exec_module(aes_accelerated_no_std_tests)
AesAcceleratedNoStdTests = aes_accelerated_no_std_tests.AcceleratedNoStdTests

aes_performance_spec = importlib.util.spec_from_file_location('aes_performance_tests', ROOT / 'scripts/aes/test-aes-performance.py')
aes_performance_tests = importlib.util.module_from_spec(aes_performance_spec)
aes_performance_spec.loader.exec_module(aes_performance_tests)
AesPerformanceTests = aes_performance_tests.AesPerformanceTests

aes_accelerated_timing_spec = importlib.util.spec_from_file_location('aes_accelerated_timing_tests', ROOT / 'scripts/aes/test-aes-accelerated-fixed-random.py')
aes_accelerated_timing_tests = importlib.util.module_from_spec(aes_accelerated_timing_spec)
aes_accelerated_timing_spec.loader.exec_module(aes_accelerated_timing_tests)
AesAcceleratedTimingTests = aes_accelerated_timing_tests.AesAcceleratedTimingTests

aes_crossover_spec = importlib.util.spec_from_file_location('aes_crossover_tests', ROOT / 'scripts/aes/test-aes-timing-slot-crossover.py')
aes_crossover_tests = importlib.util.module_from_spec(aes_crossover_spec)
aes_crossover_spec.loader.exec_module(aes_crossover_tests)
AesCrossoverTests = aes_crossover_tests.CrossoverTests

aes_packaged_diff_spec = importlib.util.spec_from_file_location('aes_packaged_diff_tests', ROOT / 'scripts/aes/test-aes-packaged-differential.py')
aes_packaged_diff_tests = importlib.util.module_from_spec(aes_packaged_diff_spec)
aes_packaged_diff_spec.loader.exec_module(aes_packaged_diff_tests)
AesPackagedDifferentialTests = aes_packaged_diff_tests.PackagedDifferentialTests

aes_fixed_random_spec = importlib.util.spec_from_file_location('aes_fixed_random_tests', ROOT / 'scripts/aes/test-aes-fixed-random.py')
aes_fixed_random_tests = importlib.util.module_from_spec(aes_fixed_random_spec)
aes_fixed_random_spec.loader.exec_module(aes_fixed_random_tests)
AesFixedRandomTests = aes_fixed_random_tests.FixedRandomTests

aes_timing_spec = importlib.util.spec_from_file_location('aes_timing_tests', ROOT / 'scripts/aes/test-aes-timing.py')
aes_timing_tests = importlib.util.module_from_spec(aes_timing_spec)
aes_timing_spec.loader.exec_module(aes_timing_tests)
AesTimingTests = aes_timing_tests.TimingTests
aes_wide_timing_spec = importlib.util.spec_from_file_location('aes_wide_timing_tests', ROOT / 'scripts/aes/test-aes-wide-timing.py')
aes_wide_timing_tests = importlib.util.module_from_spec(aes_wide_timing_spec)
aes_wide_timing_spec.loader.exec_module(aes_wide_timing_tests)
AesWideTimingTests = aes_wide_timing_tests.WideTimingTests
aes_differential_spec = importlib.util.spec_from_file_location('aes_differential_tests', ROOT / 'scripts/aes/test-aes-differential.py')
aes_differential_tests = importlib.util.module_from_spec(aes_differential_spec)
aes_differential_spec.loader.exec_module(aes_differential_tests)
AesDifferentialTests = aes_differential_tests.DifferentialTests
aes_dataflow_spec = importlib.util.spec_from_file_location('aes_dataflow_tests', ROOT / 'scripts/aes/test-aes-dataflow.py')
aes_dataflow_tests = importlib.util.module_from_spec(aes_dataflow_spec)
aes_dataflow_spec.loader.exec_module(aes_dataflow_tests)
AesDataflowTests = aes_dataflow_tests.DataflowTests
aes_arm_spec = importlib.util.spec_from_file_location('aes_arm_tests', ROOT / 'scripts/aes/test-aes-aarch64-dataflow.py')
aes_arm_tests = importlib.util.module_from_spec(aes_arm_spec)
aes_arm_spec.loader.exec_module(aes_arm_tests)
AesAarch64DataflowTests = aes_arm_tests.Aarch64DataflowTests
aes_arm_helpers_spec = importlib.util.spec_from_file_location('aes_arm_helper_tests', ROOT / 'scripts/aes/test-aes-aarch64-helpers.py')
aes_arm_helper_tests = importlib.util.module_from_spec(aes_arm_helpers_spec)
aes_arm_helpers_spec.loader.exec_module(aes_arm_helper_tests)
AesAarch64HelperTests = aes_arm_helper_tests.Aarch64HelperTests
aes_arm_rounds_spec = importlib.util.spec_from_file_location('aes_arm_round_tests', ROOT / 'scripts/aes/test-aes-aarch64-rounds.py')
aes_arm_round_tests = importlib.util.module_from_spec(aes_arm_rounds_spec)
aes_arm_rounds_spec.loader.exec_module(aes_arm_round_tests)
AesAarch64RoundTests = aes_arm_round_tests.Aarch64RoundTests
aes_arm_wrappers_spec = importlib.util.spec_from_file_location('aes_arm_wrapper_tests', ROOT / 'scripts/aes/test-aes-aarch64-wrappers.py')
aes_arm_wrapper_tests = importlib.util.module_from_spec(aes_arm_wrappers_spec)
aes_arm_wrappers_spec.loader.exec_module(aes_arm_wrapper_tests)
AesAarch64WrapperTests = aes_arm_wrapper_tests.Aarch64WrapperTests
aes_arm_core_spec = importlib.util.spec_from_file_location('aes_arm_core_tests', ROOT / 'scripts/aes/test-aes-aarch64-core.py')
aes_arm_core_tests = importlib.util.module_from_spec(aes_arm_core_spec)
aes_arm_core_spec.loader.exec_module(aes_arm_core_tests)
AesAarch64CoreTests = aes_arm_core_tests.Aarch64CoreTests
aes_arm_public_spec = importlib.util.spec_from_file_location('aes_arm_public_tests', ROOT / 'scripts/aes/test-aes-aarch64-public.py')
aes_arm_public_tests = importlib.util.module_from_spec(aes_arm_public_spec)
aes_arm_public_spec.loader.exec_module(aes_arm_public_tests)
AesAarch64PublicTests = aes_arm_public_tests.Aarch64PublicTests
aes_arm_constructors_spec = importlib.util.spec_from_file_location('aes_arm_constructors_tests', ROOT / 'scripts/aes/test-aes-aarch64-constructors.py')
aes_arm_constructors_tests = importlib.util.module_from_spec(aes_arm_constructors_spec)
aes_arm_constructors_spec.loader.exec_module(aes_arm_constructors_tests)
AesAarch64ConstructorTests = aes_arm_constructors_tests.Aarch64ConstructorTests
aes_arm_callers_spec = importlib.util.spec_from_file_location('aes_arm_callers_tests', ROOT / 'scripts/aes/test-aes-aarch64-callers.py')
aes_arm_callers_tests = importlib.util.module_from_spec(aes_arm_callers_spec)
aes_arm_callers_spec.loader.exec_module(aes_arm_callers_tests)
AesAarch64CallerTests = aes_arm_callers_tests.Aarch64CallerTests
aes_arm_native_spec = importlib.util.spec_from_file_location('aes_arm_native_tests', ROOT / 'scripts/aes/test-aes-aarch64-native.py')
aes_arm_native_tests = importlib.util.module_from_spec(aes_arm_native_spec)
aes_arm_native_spec.loader.exec_module(aes_arm_native_tests)
AesAarch64NativeTests = aes_arm_native_tests.Aarch64NativeTests
aes_arm_linked_spec = importlib.util.spec_from_file_location('aes_arm_linked_tests', ROOT / 'scripts/aes/test-aes-aarch64-linked.py')
aes_arm_linked_tests = importlib.util.module_from_spec(aes_arm_linked_spec)
aes_arm_linked_spec.loader.exec_module(aes_arm_linked_tests)
AesAarch64LinkedTests = aes_arm_linked_tests.Aarch64LinkedTests

aes_arm_linked_wrappers_spec = importlib.util.spec_from_file_location('aes_arm_linked_wrapper_tests', ROOT / 'scripts/aes/test-aes-aarch64-linked-wrappers.py')
aes_arm_linked_wrappers_tests = importlib.util.module_from_spec(aes_arm_linked_wrappers_spec)
aes_arm_linked_wrappers_spec.loader.exec_module(aes_arm_linked_wrappers_tests)
AesAarch64LinkedWrapperTests = aes_arm_linked_wrappers_tests.Aarch64LinkedWrapperTests
aes_arm_linked_public_spec = importlib.util.spec_from_file_location('aes_arm_linked_public_tests', ROOT / 'scripts/aes/test-aes-aarch64-linked-public.py')
aes_arm_linked_public_tests = importlib.util.module_from_spec(aes_arm_linked_public_spec)
aes_arm_linked_public_spec.loader.exec_module(aes_arm_linked_public_tests)
AesAarch64LinkedPublicTests = aes_arm_linked_public_tests.Aarch64LinkedPublicTests
aes_arm_linked_cleanup_spec = importlib.util.spec_from_file_location('aes_arm_linked_cleanup_tests', ROOT / 'scripts/aes/test-aes-aarch64-linked-cleanup.py')
aes_arm_linked_cleanup_tests = importlib.util.module_from_spec(aes_arm_linked_cleanup_spec)
aes_arm_linked_cleanup_spec.loader.exec_module(aes_arm_linked_cleanup_tests)
AesAarch64LinkedCleanupTests = aes_arm_linked_cleanup_tests.Aarch64LinkedCleanupTests
aes_linked_spec = importlib.util.spec_from_file_location('aes_linked_tests', ROOT / 'scripts/aes/test-aes-linked.py')
aes_linked_tests = importlib.util.module_from_spec(aes_linked_spec)
aes_linked_spec.loader.exec_module(aes_linked_tests)
AesLinkedTests = aes_linked_tests.LinkedTests
aes_linked_helpers_spec = importlib.util.spec_from_file_location('aes_linked_helper_tests', ROOT / 'scripts/aes/test-aes-linked-helpers.py')
aes_linked_helper_tests = importlib.util.module_from_spec(aes_linked_helpers_spec)
aes_linked_helpers_spec.loader.exec_module(aes_linked_helper_tests)
AesLinkedHelperTests = aes_linked_helper_tests.LinkedHelperTests
aes_linked_mix_spec = importlib.util.spec_from_file_location('aes_linked_mix_tests', ROOT / 'scripts/aes/test-aes-linked-mix.py')
aes_linked_mix_tests = importlib.util.module_from_spec(aes_linked_mix_spec)
aes_linked_mix_spec.loader.exec_module(aes_linked_mix_tests)
AesLinkedMixTests = aes_linked_mix_tests.LinkedMixTests
aes_linked_sub_spec = importlib.util.spec_from_file_location('aes_linked_sub_tests', ROOT / 'scripts/aes/test-aes-linked-substitute.py')
aes_linked_sub_tests = importlib.util.module_from_spec(aes_linked_sub_spec)
aes_linked_sub_spec.loader.exec_module(aes_linked_sub_tests)
AesLinkedSubstituteTests = aes_linked_sub_tests.LinkedSubstituteTests
aes_linked_round_spec = importlib.util.spec_from_file_location('aes_linked_round_tests', ROOT / 'scripts/aes/test-aes-linked-rounds.py')
aes_linked_round_tests = importlib.util.module_from_spec(aes_linked_round_spec)
aes_linked_round_spec.loader.exec_module(aes_linked_round_tests)
AesLinkedRoundsTests = aes_linked_round_tests.LinkedRoundsTests
aes_lifecycle_spec = importlib.util.spec_from_file_location('aes_lifecycle_tests', ROOT / 'scripts/aes/test-aes-linked-lifecycle.py')
aes_lifecycle_tests = importlib.util.module_from_spec(aes_lifecycle_spec)
aes_lifecycle_spec.loader.exec_module(aes_lifecycle_tests)
AesLinkedLifecycleTests = aes_lifecycle_tests.LinkedLifecycleTests
aes_wrapper_spec = importlib.util.spec_from_file_location('aes_wrapper_tests', ROOT / 'scripts/aes/test-aes-linked-wrappers.py')
aes_wrapper_tests = importlib.util.module_from_spec(aes_wrapper_spec)
aes_wrapper_spec.loader.exec_module(aes_wrapper_tests)
AesLinkedWrapperTests = aes_wrapper_tests.LinkedWrapperTests
aes_public_spec = importlib.util.spec_from_file_location('aes_public_tests', ROOT / 'scripts/aes/test-aes-linked-public.py')
aes_public_tests = importlib.util.module_from_spec(aes_public_spec)
aes_public_spec.loader.exec_module(aes_public_tests)
AesLinkedPublicTests = aes_public_tests.LinkedPublicTests
aes_cleanup_spec = importlib.util.spec_from_file_location('aes_cleanup_tests', ROOT / 'scripts/aes/test-aes-linked-cleanup.py')
aes_cleanup_tests = importlib.util.module_from_spec(aes_cleanup_spec)
aes_cleanup_spec.loader.exec_module(aes_cleanup_tests)
AesLinkedCleanupTests = aes_cleanup_tests.LinkedCleanupTests
sys.path.insert(0, str(ROOT / 'scripts/cryptography'))
aes_contract_spec = importlib.util.spec_from_file_location('aes_contract_tests', ROOT / 'scripts/cryptography/test-aes-owner-contract.py')
aes_contract_tests = importlib.util.module_from_spec(aes_contract_spec)
aes_contract_spec.loader.exec_module(aes_contract_tests)
AesDevelopmentOwnerTests = aes_contract_tests.OwnerContractTests

wide_contract_spec = importlib.util.spec_from_file_location('aes_wide_contract_tests', ROOT / 'scripts/cryptography/test-aes-wide-owner-contract.py')
wide_contract_tests = importlib.util.module_from_spec(wide_contract_spec)
wide_contract_spec.loader.exec_module(wide_contract_tests)
AesWideDevelopmentOwnerTests = wide_contract_tests.WideOwnerTests

provider_spec = importlib.util.spec_from_file_location('aes_provider_tests', ROOT / 'scripts/aes/test-aes-provider-runner.py')
provider_tests = importlib.util.module_from_spec(provider_spec)
provider_spec.loader.exec_module(provider_tests)
AesProviderRunnerTests = provider_tests.ProviderRunnerTests

provider_packaged_spec = importlib.util.spec_from_file_location('aes_provider_packaged_tests', ROOT / 'scripts/aes/test-aes-provider-packaged.py')
provider_packaged_tests = importlib.util.module_from_spec(provider_packaged_spec)
provider_packaged_spec.loader.exec_module(provider_packaged_tests)
AesProviderPackagedTests = provider_packaged_tests.ProviderPackagedTests
