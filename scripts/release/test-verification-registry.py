#!/usr/bin/env python3
"""Check explicit portable registrations and fixture versions without running crypto."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import runpy
import sys
import tomllib
import unittest
import verification_hkdf_dynamic_tests as hkdf_dynamic
import verification_hkdf_public_dynamic_tests as hkdf_public_dynamic
from verification_sanitizer_tests import SanitizerRegistryTests
from verification_miri_tests import MiriBindingTests
from verification_kani_tests import KaniBindingTests
from verification_additional_tests import AdditionalBindingTests
from verification_script_tests import ScriptBindingTests
from verification_assessment_tests import AssessmentBindingTests
from verification_engine_tests import EngineBindingTests
from verification_md5_checker_tests import Md5CheckerBindingTests
from verification_hosted_tests import HostedBindingTests
from verification_compiler_tests import CompilerBindingTests
from verification_codegen_tests import CodegenBindingTests
from verification_shell_tests import ShellBindingTests
from verification_checker_tests import CheckerBindingTests
from verification_source_policy_tests import PolicyBindingTests
from verification_legacy_policy_tests import LegacyPolicyBindingTests
from verification_hardened_tests import HardenedBindingTests
from verification_inventory_tests import InventoryBindingTests
from verification_control_tests import ControlBindingTests
from verification_record_policy_tests import RecordPolicyBindingTests
from verification_package_tests import PackageBindingTests
from verification_execution_tests import ExecutionBindingTests
from verification_owner_tests import OwnerBindingTests
from verification_acceptance_tests import AcceptanceBindingTests
from verification_final_tests import FinalBindingTests

ROOT = Path(__file__).resolve().parents[2]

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

# Reviewed, explicit build closures for these portable harness commands only.
# This is not automatic feature/dependency analysis or a release-family planner.
CLOSURES = {
    'brynja-aead-gcm': {'brynja-core', 'brynja-cipher-aes', 'brynja-universal-hash-ghash'},
    'brynja-legacy-hkdf': {'brynja-core', 'brynja-hash-core', 'brynja-legacy-hmac',
                          'brynja-legacy-sha1', 'brynja-legacy-md5'},
    # HKDF metadata is tested through the composition crate, so its default
    # compiled dependencies remain declared even though no hash is exercised.
    'brynja-crypto': {'brynja-core', 'brynja-hash-core', 'brynja-hash-sha2',
                      'brynja-hash-sha3', 'brynja-hash-tuple', 'brynja-hash-parallel',
                      'brynja-mac-kmac', 'brynja-mac-hmac'},
    'brynja-legacy-md5': {'brynja-core', 'brynja-hash-core'},
    'brynja-legacy-sha1': {'brynja-core', 'brynja-hash-core'},
    'brynja-hash-sha2': {'brynja-core', 'brynja-hash-core'},
    'brynja-hash-sha3': {'brynja-core', 'brynja-hash-core'},
    'brynja-mac-kmac': {'brynja-core', 'brynja-hash-core', 'brynja-hash-sha3'},
    'brynja-hash-tuple': {'brynja-core', 'brynja-hash-core', 'brynja-hash-sha3'},
    'brynja-mac-hmac': {'brynja-core', 'brynja-hash-core', 'brynja-hash-sha2', 'brynja-hash-sha3'},
    'brynja-legacy-hmac': {'brynja-core', 'brynja-hash-core', 'brynja-legacy-md5', 'brynja-legacy-sha1'},
    # Cargo builds these dev dependencies even though the portable vector
    # harness does not request native execution. Their inputs are not omitted.
    'brynja-hash-parallel': {'brynja-core', 'brynja-hash-core', 'brynja-hash-sha3',
                           'brynja-hash-sha2', 'brynja-crypto-cpu', 'brynja-crypto-cpu-std'},
}


def validate(registry):
    seen = set()
    for check in registry['checks']:
        if check.get('category', 'portable') != 'portable':
            continue
        key = (check['component'], check['id'])
        assert key not in seen, 'duplicate check'
        seen.add(key)
        argv = check['command']
        gcm_framing = key == ('aes_gcm', 'framing')
        gcm_composition = key == ('aes_gcm', 'portable-composition')
        gcm_owner = key == ('aes_gcm', 'owner-policy')
        gmac = key == ('gmac', 'portable-vectors')
        field_inputs = gcm_framing or gcm_composition or gcm_owner or gmac or key == ('ghash', 'portable-field')
        assert argv[:3] == ['cargo', '+1.100.0' if field_inputs else '+1.99.1', 'test'], 'unexpected executable'
        assert all(flag in argv for flag in ('--offline', '--locked', '--no-default-features'))
        assert '--workspace' not in argv and '--all-features' not in argv
        package = argv[argv.index('-p') + 1]
        if gmac:
            assert argv[-5:] == ['--release', '--features', 'gmac', '--test', 'gmac']
            assert check['success']['exact_tests'] == 5
            test = 'crates/brynja-crypto/tests/gmac.rs'
        elif gcm_framing:
            assert argv[-4:] == ['--features', 'aes-gcm', '--lib', 'aes_gcm::tests::']
            assert check['success']['exact_tests'] == 5
            test = 'crates/brynja-aead-gcm/src/aes_gcm/tests.rs'
        elif gcm_composition or gcm_owner:
            module = 'policy::' if gcm_owner else ''
            assert argv[-5:] == ['--release', '--features', 'aes-gcm',
                                 '--lib', f'aes_gcm::portable::{module}tests::']
            assert check['success']['exact_tests'] == (6 if gcm_owner else 5)
            test = 'crates/brynja-aead-gcm/src/aes_gcm/portable/' + ('policy/' if gcm_owner else '') + 'tests.rs'
        elif '--lib' in argv:
            assert key == ('hkdf', 'parameters'), 'unexpected library test selection'
            assert argv[-2:] == ['--lib', 'hkdf::parameters::tests::']
            test = 'crates/brynja-crypto/src/hkdf/parameter_tests.rs'
        else:
            assert '--test' in argv, 'missing test harness selection'
            harness = argv[argv.index('--test') + 1]
            test = f'crates/{package}/tests/{harness}.rs'
        assert package in CLOSURES
        groups = [registry['groups'][name] for name in check['inputs']]
        paths = {path for group in groups for path in group.get('paths', [])}
        manifests = {path for group in groups for path in group.get('toml', {})}
        locks = {name for group in groups for lock in group.get('locks', []) for name in lock['packages']}
        for name in CLOSURES[package] | {package}:
            assert f'crates/{name}/src' in paths, f'missing source: {name}'
            manifest = f'crates/{name}/Cargo.toml'
            assert manifest in manifests or (field_inputs and manifest in paths), f'missing manifest: {name}'
            assert name in locks or (field_inputs and 'Cargo.lock' in paths), f'missing lock row: {name}'
        assert test in paths, 'missing harness input'
        source = (ROOT / test).read_text()
        assert check['success']['minimum_tests'] >= 1
        for marker in check['success']['contains']:
            if marker.startswith('test ') and marker.endswith(' ... ok'):
                name = marker.removeprefix('test ').removesuffix(' ... ok')
                if gcm_framing:
                    assert name.startswith('aes_gcm::tests::'), marker
                    name = name.removeprefix('aes_gcm::tests::')
                assert re.search(r'#\[test\]\s*fn ' + re.escape(name) + r'\(', source), marker
        for path in paths:
            assert (ROOT / path).exists(), f'missing input: {path}'
        assert not any(path in ('verification/results.json', 'docs/VERIFICATION_RESULTS.md') for path in paths)
    assert {c['command'][c['command'].index('-p') + 1] for c in registry['checks'] if c.get('category', 'portable') == 'portable'} == set(CLOSURES)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = tomllib.loads((ROOT / 'verification/checks.toml').read_text())

    def test_registered_harnesses_and_explicit_closures(self):
        validate(self.registry)

    def test_x86_gcm_pair_binds_baseline_probe_and_both_toolchains(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('aes_gcm', 'x86-pair-development'))
        groups = [self.registry['groups'][key] for key in check['inputs']]
        paths = {path for group in groups for path in group.get('paths', [])}
        self.assertTrue({check['command'][1], 'assurance/aes-kernel-candidate/probe.rs',
                         'scripts/aes/check-aes-static.py', 'crates/brynja-crypto/src',
                         'crates/brynja-crypto/tests/aead_pair.rs',
                         'crates/brynja-crypto/tests/native/vectors.rs',
                         'crates/brynja-crypto-cpu/src', 'Cargo.lock'} <= paths)
        tools = {(t['program'], t.get('toolchain')) for group in groups for t in group.get('tools', [])}
        for version in ('1.90.0', '1.100.0'):
            self.assertTrue({('rustc', version), ('cargo', version)} <= tools)
            self.assertIn(f'{version}: required AES-NI and PCLMUL composition passed',
                          check['success']['unique_lines'])
            self.assertIn(f'{version}: staged native error and unwind sweeps passed',
                          check['success']['unique_lines'])
        self.assertIn(('python3', None), tools)
        self.assertEqual(check['platform'], 'linux-x86_64')

    def test_installed_aead_consumers_bind_route_specific_evidence(self):
        for native in (False, True):
            ident = 'installed-x86-consumer' if native else 'installed-portable-consumer'
            check, = (c for c in self.registry['checks'] if (c['component'], c['id']) == ('aes_gcm', ident))
            self.assertEqual(check['command'], ['python3', 'scripts/aes-gcm/check-installed-consumer.py']
                             + (['--native-x86'] if native else []))
            groups = [self.registry['groups'][key] for key in check['inputs']]
            paths = {path for group in groups for path in group.get('paths', [])}
            self.assertTrue({check['command'][1], 'assurance/aead-installed-consumer/main.rs',
                             'assurance/aes-gcm-consumer/tests', 'crates/brynja-crypto-cpu',
                             'scripts/aes-gcm/check-packaged-api.py', 'assurance/aes-kernel-candidate/probe.rs'} <= paths)
            features = ('aes-gcm-execution', 'gmac-execution') if native else ('aes-gcm', 'gmac')
            marker = 'AEAD_INSTALLED_NATIVE_PASS' if native else 'AEAD_INSTALLED_PORTABLE_PASS'
            self.assertEqual(set(check['success']['unique_lines']), {marker} | {
                f'{version} {route} {feature}: installed consumer passed'
                for version in ('1.90.0', '1.100.0') for route in ('standalone', 'direct', 'facade') for feature in features})
            if native:
                self.assertEqual(check['platform'], 'linux-x86_64')
                self.assertIn('scripts/aes-gcm/paired_linked.py', paths)
                self.assertTrue(any(t['program'] == 'llvm-objdump' for group in groups for t in group.get('tools', [])))

    def test_gcm_transaction_proofs_track_the_production_boundary(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('aes_gcm', 'transaction-proof'))
        self.assertEqual(check['inputs'], ['kani-tools', 'kani-setup', 'aes-gcm-transaction'])
        paths = set(self.registry['groups']['aes-gcm-transaction']['paths'])
        production = 'crates/brynja-aead-gcm/src/aes_gcm/portable/transaction.rs'
        fixture = 'assurance/aes-gcm-transaction'
        self.assertTrue({production, production.replace('/transaction.rs', '.rs'),
                         fixture + '/src', fixture + '/Cargo.toml', fixture + '/Cargo.lock',
                         check['command'][1]} <= paths)
        self.assertIn(f'#[path = "../../../{production}"]', (ROOT / fixture / 'src/lib.rs').read_text())
        self.assertEqual(check['success']['unique_lines'], ['separate_commit: verified',
                         'in_place_commit: verified', 'AES_GCM_TRANSACTION_PROOFS_COMPLETE'])

    def test_gmac_selection_does_not_treat_failed_decrypt_with_text_as_gmac(self):
        select = runpy.run_path(str(ROOT / 'scripts/gmac/check-consumer.py'))['select_gmac']
        records = ['seal\tk\ti\t\t\t\tt', 'reject\tk\ti\ta\t01\t\tt',
                   'open\tk\ti\ta\t01\t02\tt', 'reject\tk\ti\ta\t\t\tt']
        self.assertEqual(list(select(records)), ['seal\tk\ti\t\tt', 'reject\tk\ti\ta\tt'])

    def test_gmac_replay_binds_only_gmac_routes_and_all_observed_outputs(self):
        groups = self.registry['groups']
        fixture = 'assurance/gmac-consumer'
        paths = set(groups['gmac-consumer']['paths'])
        lock = tomllib.loads((ROOT / fixture / 'Cargo.lock').read_text())
        self.assertTrue({f"crates/{p['name']}" for p in lock['package']
                         if p['name'] != 'gmac-consumer'} <= paths)
        self.assertTrue({fixture + '/' + file for file in ('src', 'Cargo.toml', 'Cargo.lock')} <= paths)
        manifest = tomllib.loads((ROOT / fixture / 'Cargo.toml').read_text())
        for route, dep in [('direct', 'brynja-crypto'), ('facade', 'brynja')]:
            self.assertEqual(manifest['features'][route], ['dep:' + dep])
            self.assertEqual(manifest['dependencies'][dep]['features'], ['gmac'])
            self.assertIs(manifest['dependencies'][dep]['default-features'], False)
        self.assertEqual(set(groups['gmac-gcmvs']['paths']),
                         {'scripts/aes-gcm/check-gcmvs.py', fixture + '/examples/nist.rs'})
        self.assertEqual(groups['gmac-gcmvs']['optional_paths'], ['references/local/gcmtestvectors.zip'])
        for cid, mode, summary in [('public-consumer', 'public', 'public GMAC, feature isolation, typed tag, Cortex-M compile'),
                                   ('nist-aad-only', 'nist', 'generate=3375 verify=1657 reject=1718')]:
            check, = (c for c in self.registry['checks'] if (c['component'], c['id']) == ('gmac', cid))
            self.assertEqual(check['command'], ['python3', 'scripts/gmac/check-consumer.py', mode])
            self.assertIn(check['command'][1], paths)
            self.assertEqual(check['inputs'], ['gmac-consumer', 'hkdf-msrv'] + (['gmac-gcmvs'] if mode == 'nist' else []))
            self.assertEqual(check['success']['unique_lines'],
                             [f'{v} {r}: {summary}' for v in ('1.90.0', '1.100.0') for r in ('direct', 'facade')]
                             + [f'GMAC_{mode.upper()}_COMPLETE'])

    def test_gcm_public_consumer_tracks_both_routes_and_their_sources(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('aes_gcm', 'public-consumer'))
        self.assertEqual(check['command'], ['python3', 'scripts/aes-gcm/check-public-consumer.py'])
        self.assertIn('hkdf-msrv', check['inputs'])
        group = self.registry['groups']['aes-gcm-consumer']
        consumer = 'assurance/aes-gcm-consumer'
        lock = tomllib.loads((ROOT / consumer / 'Cargo.lock').read_text())
        required = {f"crates/{p['name']}" for p in lock['package'] if p['name'] != 'aes-gcm-consumer'}
        self.assertTrue(required | {check['command'][1], consumer + '/src', consumer + '/Cargo.toml',
                                    consumer + '/Cargo.lock'} <= set(group['paths']))
        self.assertEqual(check['success']['contains'], ['AES_GCM_PUBLIC_CONSUMER_COMPLETE'])

    def test_gmac_differential_has_independent_oracle_and_exact_route_counts(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('gmac', 'boundary-differential'))
        self.assertEqual(check['inputs'], ['gmac-consumer', 'hkdf-msrv', 'gmac-boundaries'])
        group = self.registry['groups']['gmac-boundaries']
        self.assertEqual(group['tools'], [{'program': 'go'}])
        self.assertEqual(set(group['paths']), {check['command'][1], 'assurance/gmac-oracle/boundaries.go',
                                               'assurance/gmac-consumer/examples/nist.rs'})
        self.assertEqual(check['success']['unique_lines'], [
            f'{v} {r}: generate=2730 verify=2730 reject=2730'
            for v in ('1.90.0', '1.100.0') for r in ('direct', 'facade')] + ['GMAC_BOUNDARY_COMPLETE'])

    def test_gcm_differential_binds_oracle_replay_and_both_compilers(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('aes_gcm', 'boundary-differential'))
        self.assertEqual(check['inputs'], ['aes-gcm-boundaries', 'aes-gcm-consumer', 'hkdf-msrv'])
        group = self.registry['groups']['aes-gcm-boundaries']
        self.assertEqual(group['tools'], [{'program': 'go'}])
        self.assertTrue({check['command'][1], 'assurance/aes-gcm-oracle/boundaries.go',
                         'assurance/aes-gcm-consumer/examples/gcmvs.rs',
                         'scripts/repository/facade_cargo_environment.py'} <= set(group['paths']))
        self.assertEqual(check['success']['unique_lines'], [
            f'{v}: seal=22050 open=22050 reject=22050; 11025 messages, both layouts'
            for v in ('1.90.0', '1.100.0')] + ['AES_GCM_BOUNDARY_DIFFERENTIAL_COMPLETE'])

    def test_ghash_field_and_lifecycle_contracts(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'ghash'}
        groups = dict(self.registry['groups'])
        for include in self.registry['includes']:
            groups.update(json.loads((ROOT / include).read_text())['groups'])
        self.assertEqual(set(checks), {'portable-field', 'miri-lifecycle', 'asan-lifecycle', 'mid-update-retirement',
                                      'x86-update-codegen', 'cross-update-codegen', 'raw-feature-gate',
                                      'first-host-observation-replay', 'packaged-public-api', 'packaged-candidates',
                                      'packaged-x86-runtime', 'packaged-rv64-runtime', 'packaged-pmull-runtime',
                                      'amd-throughput-observation-replay', 'aws-throughput-observation-replay',
                                      'apple-throughput-observation-replay', 'rv64-throughput-observation-replay',
                                      'intel-throughput-observation-replay',
                                      'pclmul-timing-observation-replay',
                                      'pmull-timing-observation-replay',
                                      'rv64-timing-observation-replay',
                                      'rv64-branch-observation-replay',
                                      'rv64-cache-observation-replay',
                                      'apple-counter-sample-replay',
                                      'amd-counter-observation-replay',
                                      'aws-counter-observation-replay',
                                      'linked-timing-code-replay',
                                      'rv64-vector-capability-qemu',
                                      'pclmul-candidate-msrv', 'pclmul-candidate-latest',
                                      'pclmul-unavailable-qemu', 'pclmul-incremental-msrv',
                                      'pclmul-incremental-latest', 'pclmul-incremental-qemu',
                                      'pmull-field-qemu-msrv', 'pmull-field-qemu-latest',
                                      'rv64-field-qemu-msrv', 'rv64-field-qemu-latest',
                                      'rv64-incremental-qemu-msrv', 'rv64-incremental-qemu-latest',
                                      'pmull-incremental-qemu-msrv', 'pmull-incremental-qemu-latest',
                                      'pmull-incremental-qemu-denied',
                                      'pclmul-scalar-aes-msrv', 'pclmul-scalar-aes-latest', 'pclmul-scalar-aes-qemu'})
        throughput = checks['amd-throughput-observation-replay']
        retirement = checks['mid-update-retirement']
        self.assertEqual(retirement['success']['exact_tests'], 1)
        self.assertEqual(retirement['command'][-2], '--exact')
        self.assertIn('test ' + retirement['command'][-1] + ' ... ok', retirement['success']['contains'])
        self.assertEqual(throughput['category'], 'record')
        self.assertEqual(throughput['command'], ['python3', 'scripts/ghash/test-throughput.py'])
        self.assertEqual(throughput['inputs'], ['ghash-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-amd-9950x3d',
                      groups['ghash-throughput-replay']['paths'])
        arm = checks['aws-throughput-observation-replay']
        self.assertEqual(arm['category'], 'record')
        self.assertEqual(arm['command'], ['python3', 'scripts/ghash/test-arm-throughput.py'])
        self.assertEqual(arm['inputs'], ['ghash-arm-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-aws-neoverse-v2',
                      groups['ghash-arm-throughput-replay']['paths'])
        apple = checks['apple-throughput-observation-replay']
        self.assertEqual(apple['category'], 'record')
        self.assertEqual(apple['command'], ['python3', 'scripts/ghash/test-apple-throughput.py'])
        self.assertEqual(apple['inputs'], ['ghash-apple-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-apple-m2-pro',
                      groups['ghash-apple-throughput-replay']['paths'])
        rv = checks['rv64-throughput-observation-replay']
        self.assertEqual(rv['category'], 'record')
        self.assertEqual(rv['command'], ['python3', 'scripts/ghash/test-rv64-throughput.py'])
        self.assertEqual(rv['inputs'], ['ghash-rv64-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-spacemit-x60',
                      groups['ghash-rv64-throughput-replay']['paths'])
        intel = checks['intel-throughput-observation-replay']
        self.assertEqual(intel['category'], 'record')
        self.assertEqual(intel['command'], ['python3', 'scripts/ghash/test-intel-throughput.py'])
        self.assertEqual(intel['inputs'], ['ghash-intel-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-intel-6975p-c',
                      groups['ghash-intel-throughput-replay']['paths'])
        for endpoint in ('msrv', 'latest', 'qemu'):
            row = checks['pclmul-scalar-aes-' + endpoint]
            self.assertEqual(row['command'][row['command'].index('--features') + 1],
                             'hazmat-ghash,cpu,hazmat-aes-block')
            self.assertIn('--no-default-features', row['command'])
            self.assertEqual(row['command'][-3:], ['--test', 'ghash_field', 'scalar_aes::'])
            markers = {f'test scalar_aes::aes{width} ... ok' for width in (128, 192, 256)}
            if endpoint == 'qemu':
                markers.add('test scalar_aes::emulated_cpu_has_pclmul_but_no_aes ... ok')
                self.assertEqual(row['environment']['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER'],
                                 'qemu-x86_64 -cpu max,+pclmulqdq,-aes,-vaes')
            self.assertEqual(set(row['success']['contains']), markers)
            self.assertEqual(row['success']['exact_tests'], len(markers))
            self.assertIn('ghash-scalar-pair', row['inputs'])
        for endpoint in ('msrv', 'latest', 'qemu'):
            row = checks['pclmul-incremental-' + endpoint]
            self.assertEqual(row['environment']['BRYNJA_GHASH_EVIDENCE'], '1')
            self.assertIn('--cfg brynja_ghash_pclmul_evidence', row['environment']['RUSTFLAGS'])
            self.assertIn('hazmat-ghash,cpu', row['command'])
            self.assertTrue({'ghash-owner-evidence', 'cpu-source', 'ghash-portable-field',
                             'ghash-lifecycle'} <= set(row['inputs']))
            self.assertEqual(row['success']['exact_tests'], 1 if endpoint == 'qemu' else 16)
            if endpoint == 'qemu':
                self.assertIn('-pclmulqdq', row['environment']['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER'])
                self.assertIn('--exact', row['command'])
            else:
                self.assertIn('ghash_lifecycle', row['command'])
                self.assertIn('CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER', row['reject_environment'])
        qemu = checks['pclmul-unavailable-qemu']
        self.assertEqual(qemu['environment']['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER'],
                         'qemu-x86_64 -cpu max,+aes,-pclmulqdq')
        self.assertEqual(qemu['success']['exact_tests'], 1)
        self.assertIn('--exact', qemu['command'])
        for endpoint, version in [('msrv', '1.90.0'), ('latest', '1.100.0')]:
            arm = checks[f'pmull-field-qemu-{endpoint}']
            rv = checks[f'rv64-field-qemu-{endpoint}']
            self.assertEqual(rv['command'], ['python3','scripts/ghash/check-rv64-field.py',version])
            self.assertEqual(rv['category'], 'emulated-control')
            self.assertEqual(rv['success']['exact_tests'], 13)
            self.assertEqual(rv['success']['unique_lines'],
                [f'GHASH_RV64_FIELD_PASS: {version}; emulated both, Zbkc alone, AES without CLMUL'])
            self.assertTrue({'ghash-rv64-qemu','cpu-source','ghash-candidate-build'} <= set(rv['inputs']))
            rv_owner = checks[f'rv64-incremental-qemu-{endpoint}']
            self.assertEqual(rv_owner['command'], [*rv['command'], '--incremental'])
            self.assertEqual(rv_owner['success']['exact_tests'], 41)
            self.assertEqual(rv_owner['success']['unique_lines'],
                [f'GHASH_RV64_INCREMENTAL_PASS: {version}; emulated both, Zbkc alone, AES without CLMUL'])
            self.assertTrue(set(rv['inputs']) | {'ghash-owner-evidence', 'ghash-scalar-pair',
                'ghash-lifecycle', 'ghash-portable-field'} <= set(rv_owner['inputs']))
            self.assertEqual(arm['command'], ['cargo', '+' + version, 'test', '--locked', '--offline',
                '--release', '--no-default-features', '-p', 'brynja-crypto-cpu', '--target',
                'aarch64-unknown-linux-musl', '--lib', 'ghash_pmull::', '--', '--include-ignored'])
            self.assertEqual(arm['category'], 'emulated-control')
            self.assertEqual(arm['environment']['CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER'],
                             'qemu-aarch64 -cpu max')
            self.assertTrue({'cpu-source', 'aes-kernel-qemu', 'ghash-candidate-build'} <= set(arm['inputs']))
            self.assertEqual(arm['success']['exact_tests'], 5)
            self.assertEqual(set(arm['success']['contains']), {f'test ghash_pmull::{name} ... ok' for name in
                ('every_basis_pair_and_dense_inputs', 'nist_framed_recurrence',
                 'admission::tests::missing_bundle_never_calls_the_kernel',
                 'admission::tests::wrong_kat_is_terminal_in_both_modes',
                 'admission::tests::unwind_latches_and_success_does_not_repeat_kat')})
            owner = checks['pmull-incremental-qemu-' + endpoint]
            self.assertEqual(owner['environment']['BRYNJA_GHASH_EVIDENCE'], '1')
            self.assertEqual(owner['command'][1], '+' + version)
            self.assertEqual(owner['environment']['RUSTFLAGS'], '--cfg brynja_ghash_pmull_evidence')
            self.assertIn('hazmat-ghash,cpu,hazmat-aes-block', owner['command'])
            self.assertEqual(owner['command'][-4:], ['--test','ghash_field','--test','ghash_lifecycle'])
            self.assertTrue({'ghash-owner-evidence','ghash-scalar-pair','cpu-source','aes-kernel-qemu'} <= set(owner['inputs']))
            self.assertEqual(owner['success']['exact_tests'], 19)
            self.assertTrue({f'test scalar_aes::aes{width} ... ok' for width in (128,192,256)} <= set(owner['success']['contains']))
            row = checks[f'pclmul-candidate-{endpoint}']
            self.assertEqual(row['platform'], 'linux-x86_64')
            self.assertEqual(row['command'], ['cargo', '+' + version, 'test', '--locked', '--offline',
                '--release', '--no-default-features', '-p', 'brynja-crypto-cpu', '--lib',
                'ghash_pclmul::', '--', '--include-ignored'])
            self.assertIn('cpu-source', row['inputs'])
            self.assertEqual(row['success']['exact_tests'], 5)
            self.assertEqual(len(set(row['success']['contains'])), 5)
        denied = checks['pmull-incremental-qemu-denied']
        self.assertIn('--cfg brynja_ghash_deny_pmull', denied['environment']['RUSTFLAGS'])
        self.assertEqual(denied['command'][-2:], ['--exact','pmull::masked_pmull_fails_closed_even_on_empty_finish'])
        self.assertEqual(denied['success']['exact_tests'], 1)
        packaged = checks['packaged-public-api']
        candidate = checks['packaged-candidates']
        self.assertEqual(candidate['platform'], 'linux-x86_64')
        self.assertTrue(set(packaged['inputs']) <= set(candidate['inputs']))
        self.assertIn(candidate['command'][1], groups['ghash-candidate-consumer']['paths'])
        self.assertEqual(candidate['success']['unique_lines'], ['GHASH_PACKAGED_CANDIDATES_COMPLETE'])
        self.assertEqual(packaged['command'], ['python3', 'scripts/ghash/check-packaged-api.py'])
        self.assertEqual(packaged['success'], {'contains': ['GHASH_PACKAGED_PORTABLE_COMPLETE']})
        inputs = {p for g in packaged['inputs'] for p in groups[g].get('paths', [])}
        self.assertTrue({'assurance/ghash-public-api', 'scripts/hkdf/check-hkdf-public-api.py',
                         'crates/brynja', 'crates/brynja-crypto', packaged['command'][1]} <= inputs)
        for name, count in [('portable-field', 10), ('miri-lifecycle', 4), ('asan-lifecycle', 4)]:
            row = checks[name]
            self.assertEqual(row['success'], {'minimum_tests': count, 'exact_tests': count,
                             'contains': [f'test result: ok. {count} passed; 0 failed; 0 ignored;']})
            paths = {p for group in row['inputs'] for p in groups[group].get('paths', [])}
            self.assertTrue({'Cargo.lock', 'Cargo.toml', 'crates/brynja-crypto/src',
                             'crates/brynja-crypto/Cargo.toml'} <= paths)
            if name == 'portable-field':
                self.assertIn('crates/brynja-crypto/tests/ghash_vectors', paths)
                self.assertEqual(row['command'][-2:], ['--test', 'ghash_field'])
                continue
            tool = name.split('-')[0]
            self.assertIn('crates/brynja-crypto/tests/ghash_lifecycle.rs', paths)
            self.assertIn(tool + '-tools', row['inputs'])
            self.assertEqual(row['platform'], 'linux-x86_64')
            self.assertEqual(row['command'], ['cargo', '+nightly-2026-09-11'] +
                             (['miri'] if tool == 'miri' else []) +
                             ['test', '--locked', '--offline', '--target', 'x86_64-unknown-linux-gnu',
                              '-p', 'brynja-crypto', '--no-default-features', '--features', 'hazmat-ghash', '--test', 'ghash_lifecycle'])
        asan = checks['asan-lifecycle']
        self.assertEqual(asan['environment']['RUSTFLAGS'], '-Zsanitizer=address')
        self.assertEqual(asan['environment']['ASAN_OPTIONS'], 'detect_leaks=1:halt_on_error=1:exitcode=1')
        self.assertEqual(asan['environment']['LSAN_OPTIONS'], 'exitcode=23')
        self.assertIn('CARGO_ENCODED_RUSTFLAGS', asan['reject_environment'])

    def test_aes_initial_checks_pin_harnesses_and_counts(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'aes'}
        expected = {'standalone-archive-identity': 0, 'vectors': 6, 'rounds-and-faults': 17, 'msrv-vectors': 6,
                    'ownership': 11, 'optimized-vectors': 6, 'no-std-thumb': 0,
                    'asan-vectors': 6, 'miri-ownership': 1, 'asan-faults': 17,
                    'miri-public': 1, 'differential': 1, 'field-layout-proof': 0,
                    'api-msrv': 0, 'api-current': 0, 'mutation-controls': 0,
                    'owner-dispatch': 0, 'operation-cleanup': 0, 'owner-contract': 0,
                    'downstream': 0, 'downstream-matrix': 0, 'timing-screen': 0,
                    'dataflow-review': 0, 'aarch64-dataflow-review': 0, 'aarch64-linked-helpers-review': 0, 'provider-native': 51, 'provider-msrv': 51,
                    'provider-asan': 51, 'provider-miri': 51, 'provider-api-current': 0,
                    'provider-api-msrv': 0, 'provider-no-std': 0, 'provider-docs': 1, 'provider-packaged': 0,
                    'wide-vectors': 8, 'wide-msrv-vectors': 8, 'wide-optimized-vectors': 8,
                    'wide-asan-vectors': 8, 'wide-miri-ownership': 2,
                    'wide-api-msrv': 0, 'wide-api-current': 0,
                    'wide-kat': 4, 'wide-msrv-kat': 4, 'wide-optimized-kat': 4,
                    'wide-asan-kat': 4, 'wide-differential': 2, 'wide-operation-cleanup': 0,
                    'wide-timing-screen': 0, 'packaged-portable': 0,
                    'avs-msrv-direct': 12, 'avs-msrv-facade': 12,
                    'avs-current-direct': 12, 'avs-current-facade': 12,
                    'packaged-diff-msrv-direct': 8, 'packaged-diff-msrv-facade': 8,
                    'packaged-diff-current-direct': 8, 'packaged-diff-current-facade': 8,
                    'packaged-fixed-random-msrv': 4, 'packaged-fixed-random-current': 4,
                    'packaged-fixed-random-arm-msrv': 4, 'packaged-fixed-random-arm-current': 4,
                    'packaged-arm-native-msrv': 0, 'packaged-arm-native-current': 0,
                    'packaged-linked-msrv': 0, 'packaged-linked-current': 0,
                    'packaged-lifecycle-msrv': 0, 'packaged-lifecycle-current': 0}
        for endpoint in ('msrv', 'current'):
            expected[f'riscv-qemu-{endpoint}'] = 148
            expected[f'riscv-linked-{endpoint}'] = 0
            expected[f'riscv-startup-{endpoint}'] = 0
            for route in ('direct', 'facade'):
                for mode, admission in (('native', 'static'), ('arm-qemu', 'static'), ('arm-qemu', 'hosted')):
                    expected[f'roundtrip-{mode}-{admission}-{endpoint}-{route}'] = 6
                expected[f'riscv-avs-{endpoint}-{route}'] = 12
                expected[f'riscv-oracle-{endpoint}-{route}'] = 8
                expected[f'riscv-no-std-{endpoint}-{route}'] = 0
            expected[f'accelerated-arm-startup-{endpoint}'] = 0
            expected[f'accelerated-arm-hosted-startup-{endpoint}'] = 0
            expected[f'accelerated-x86-startup-{endpoint}'] = 0
            expected[f'accelerated-public-linked-{endpoint}'] = 0
            expected[f'accelerated-secret-linked-{endpoint}'] = 0
            expected[f'accelerated-ephemeral-linked-{endpoint}'] = 0
            expected[f'accelerated-ephemeral-public-linked-{endpoint}'] = 0
            expected[f'accelerated-lifecycle-linked-{endpoint}'] = 0
            for admission in ('static', 'hosted'):
                expected[f'accelerated-arm-cleanup-{admission}-{endpoint}'] = 0
                expected[f'accelerated-arm-constructors-{admission}-{endpoint}'] = 0
                expected[f'accelerated-arm-cached-{admission}-{endpoint}'] = 0
                expected[f'accelerated-arm-ephemeral-{admission}-{endpoint}'] = 0
            for mode, admission in (('native', 'static'), ('arm-qemu', 'static'), ('arm-qemu', 'hosted')):
                expected[f'accelerated-linked-{mode}-{admission}-{endpoint}'] = 0
            for route in ('direct', 'facade'):
                for admission, mode, suite in (('static', 'native', 'avs'),
                                                ('static', 'native', 'differential'),
                                                ('static', 'arm-qemu', 'avs'),
                                                ('hosted', 'arm-qemu', 'avs')):
                    expected[f'accelerated-{suite}-{admission}-{mode}-{endpoint}-{route}'] = 8 if suite == 'differential' else 12
            expected[f'execution-api-{endpoint}'] = 0
            for mode in ('native', 'arm-qemu'):
                expected[f'hosted-{mode}-{endpoint}'] = 6
                expected[f'dit-{mode}-{endpoint}'] = 11 if mode == 'arm-qemu' else 4
            for mode in ('native', 'baseline', 'arm-qemu'):
                expected[f'static-{mode}-{endpoint}'] = 7 if mode == 'baseline' else 26
            for arch in ('x86', 'arm-qemu'):
                expected[f'kernel-{arch}-{endpoint}'] = 5
                expected[f'expansion-{arch}-{endpoint}'] = 10
            for profile, count in (('minimal', 32), ('all', 186)):
                expected[f'feature-{endpoint}-{profile}-test'] = count
                expected[f'feature-{endpoint}-{profile}-doc'] = 0
        for route in ('direct', 'facade'):
            expected[f'accelerated-sanitizers-{route}'] = 26
            for compiler in ('msrv', 'current'):
                expected[f'accelerated-no-std-{route}-{compiler}'] = 0
                expected[f'performance-fixture-{route}-{compiler}'] = 4
                expected[f'accelerated-timing-fixture-{route}-{compiler}'] = 4
                expected[f'timing-controls-fixture-{route}-{compiler}'] = 8
                expected[f'timing-dispatch-fixture-{route}-{compiler}'] = 10
                expected[f'timing-batch-fixture-{route}-{compiler}'] = 10
                expected[f'timing-crossover-fixture-{route}-{compiler}'] = 13
        self.assertEqual(set(checks), set(expected))
        for name, count in expected.items():
            check = checks[name]
            for field in ('component', 'id', 'category'):
                self.assertRegex(check[field], r'^[a-z0-9_-]+$')
            input_group = ('aes-leaf-identity' if name == 'standalone-archive-identity' else
                           'aes-kernel-candidate' if name.startswith('kernel-') else
                           'aes-packaged' if name.startswith(('packaged-', 'avs-')) else 'aes-build')
            self.assertIn(input_group, check['inputs'])
            self.assertNotIn('--workspace', check['command'])
            if check['command'][0] == 'cargo':
                command = check['command']
                if name.startswith('feature-'):
                    _, endpoint, profile, action = name.split('-')
                    version = '1.90.0' if endpoint == 'msrv' else '1.99.1'
                    flag = '--no-default-features' if profile == 'minimal' else '--all-features'
                    self.assertEqual(command, ['cargo', '+'+version, action, '--locked', '--offline',
                                             '-p', 'brynja-cipher-aes', '-p', 'brynja-universal-hash-ghash', '-p', 'brynja-aead-gcm',
                                             '-p', 'brynja-crypto', '-p', 'brynja', flag]
                                     + (['--no-deps'] if action == 'doc' else []))
                    self.assertIn('aes-feature-integration', check['inputs'])
                    self.assertEqual(self.registry['groups']['aes-feature-integration']['paths'],
                                     ['Cargo.toml', 'Cargo.lock', 'crates'])
                    self.assertIn('LD_LIBRARY_PATH', check['reject_environment'])
                    if action == 'doc':
                        self.assertEqual(check['success']['contains'], ['Generated'])
                    self.assertEqual(check['success'].get('allow_ignored', False),
                                     action == 'test' and profile == 'all')
                else:
                    self.assertIn('--features', command)
                    features = 'hazmat-aes-block,external-key-provider' if name.startswith('provider-') else 'hazmat-aes-block'
                    self.assertEqual(command[command.index('--features') + 1], features)
            if count:
                self.assertEqual(check['success']['exact_tests'], count)
                self.assertEqual(check['success']['minimum_tests'], count)
            self.assertIn('RUSTC_WRAPPER', check['reject_environment'])
        self.assertEqual(checks['rounds-and-faults']['command'][-2:], ['--lib', 'aes::'])
        self.assertEqual(checks['ownership']['command'][-2:], ['--doc', 'aes::'])
        for name in ('wide-vectors', 'wide-msrv-vectors', 'wide-optimized-vectors',
                     'wide-asan-vectors', 'wide-miri-ownership'):
            command = checks[name]['command']
            self.assertEqual(command[command.index('--test') + 1], 'aes_wide')
        for name, version in (('wide-api-msrv', '1.90.0'), ('wide-api-current', '1.99.1')):
            self.assertEqual(checks[name]['command'], ['python3', 'scripts/aes/check-aes-wide-api.py', version])
            self.assertEqual(checks[name]['success']['unique_lines'], [f'AES_WIDE_API_PASS: {version} 76 paired probes'])
        self.assertIn('crates/brynja-crypto/tests/aes_wide.rs', self.registry['groups']['aes-build']['paths'])
        for name in ('wide-kat', 'wide-msrv-kat', 'wide-optimized-kat', 'wide-asan-kat'):
            command = checks[name]['command']
            self.assertEqual(command[command.index('--test') + 1], 'aes_wide_kat')
            self.assertEqual(command[-2:], ['--', '--nocapture'])
            self.assertEqual(checks[name]['success']['unique_lines'],
                             ['AES192_KAT_RECORDS: 700', 'AES256_KAT_RECORDS: 810'])
        oracle = checks['wide-differential']
        for name, suite in (('wide-differential', 'wide'), ('differential', '128')):
            registered = checks[name]
            self.assertEqual(registered['command'], ['python3', 'scripts/aes/check-aes-differential.py', suite])
            self.assertIn('aes-differential-runner', registered['inputs'])
            self.assertIn('BRYNJA_OPENSSL', registered['reject_environment'])
            for variable in ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'OPENSSL_ia32cap'):
                self.assertIn(variable, registered['reject_environment'])
            self.assertIn('Independent oracle SHA-256:', registered['success']['contains'])
            self.assertIn('AES differential executable identity: unchanged; shared libraries not measured', registered['success']['unique_lines'])
        self.assertEqual(oracle['success']['unique_lines'],
                         ['AES differential executable identity: unchanged; shared libraries not measured'] +
                         [f'AES{bits}_{cache}OPENSSL_COMPARISONS: 4096' for bits in (192, 256) for cache in ('', 'CACHED_')])
        self.assertIn('aes-oracle', oracle['inputs'])
        self.assertEqual(checks['miri-ownership']['command'][-3:],
                         ['output_outlives_key_and_explicit_clear_preserves_canaries', '--', '--exact'])
        for name in ('vectors','msrv-vectors','optimized-vectors','asan-vectors'):
            command = checks[name]['command']
            self.assertEqual(command[command.index('--test') + 1], 'aes128')
        sanitizer = checks['asan-vectors']
        self.assertEqual(sanitizer['command'][:3], ['cargo', '+nightly-2026-09-11', 'test'])
        self.assertEqual(sanitizer['environment']['RUSTFLAGS'], '-Zsanitizer=address')
        self.assertEqual(sanitizer['environment']['ASAN_OPTIONS'], 'detect_leaks=1:halt_on_error=1:exitcode=1')
        self.assertEqual(sanitizer['environment']['LSAN_OPTIONS'], 'exitcode=23')
        self.assertEqual(sanitizer['environment']['CARGO_ENCODED_RUSTFLAGS'], '')
        self.assertIn('asan-tools', sanitizer['inputs'])
        miri = checks['miri-ownership']
        self.assertEqual(miri['command'][:4], ['cargo', '+nightly-2026-09-11', 'miri', 'test'])
        self.assertEqual(miri['environment']['MIRIFLAGS'], '-Zmiri-report-progress=10000000')
        self.assertIn('miri-tools', miri['inputs'])
        for check in (sanitizer, miri):
            self.assertEqual(check['platform'], 'linux-x86_64')
            self.assertEqual(check['environment']['RUSTUP_AUTO_INSTALL'], '0')

        self.assertEqual(checks['asan-faults']['environment'], sanitizer['environment'])
        self.assertEqual(checks['asan-faults']['command'][-4:],
                         ['--lib', '--target', 'x86_64-unknown-linux-gnu', 'aes::'])
        self.assertEqual(checks['miri-public']['environment'], miri['environment'])
        self.assertEqual(checks['miri-public']['command'][-3:],
                         ['public_ciphertext_commit_preserves_inputs_and_canaries', '--', '--exact'])
        oracle = checks['differential']
        self.assertEqual(oracle['command'], ['python3', 'scripts/aes/check-aes-differential.py', '128'])
        self.assertEqual(oracle['success']['unique_lines'], ['AES differential executable identity: unchanged; shared libraries not measured', 'AES_OPENSSL_COMPARISONS: 4096', 'AES_CACHED_OPENSSL_COMPARISONS: 4096'])
        self.assertIn('aes-oracle', oracle['inputs'])
        self.assertEqual(self.registry['groups']['aes-oracle']['tools'], [{'program': 'openssl'}])

    def test_aes_downstream_binding_and_dependency_closure(self):
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'downstream')
        consumer = aes_consumer_tests.consumer
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-consumer.py'])
        self.assertEqual(check['success']['contains'], ['AES downstream: PASS;'])
        self.assertEqual(check['success']['unique_lines'], [consumer.MARKER] + [
            f'AES_DOWNSTREAM_HOST: {compiler} {route} {profile} 21 exact tests'
            for compiler in consumer.CURRENT_TOOLCHAINS for route in consumer.ROUTES for profile in ('debug', 'release')
        ] + [f'AES_DOWNSTREAM_TARGET: {compiler} {route} thumbv7em-none-eabi compile-only'
             for compiler in consumer.CURRENT_TOOLCHAINS for route in consumer.ROUTES] + consumer.FEATURE_MARKERS)
        self.assertTrue({'aes-build', 'aes-consumer', 'current-public-api-compiler', 'hkdf-msrv'} <= set(check['inputs']))
        tools = self.registry['groups']['current-public-api-compiler']['tools']
        self.assertEqual({(t['program'], t['toolchain']) for t in tools},
                         {(program, consumer.CURRENT_TOOLCHAINS[-1]) for program in ('cargo', 'rustc')})
        paths = self.registry['groups']['aes-consumer']['paths']
        for name in consumer.FACADE:
            self.assertIn('crates/' + name, paths)
        for name in consumer.FILES:
            self.assertIn('assurance/aes-public-api/' + name, paths)
        for name in ('scripts/aes/check-aes-consumer.py', 'scripts/aes/test-aes-consumer.py',
                     'scripts/hmac/hmac_verifiers.py', 'scripts/repository/facade_cargo_environment.py'):
            self.assertIn(name, paths)

    def test_aes_consumer_matrix_exact_compilers_and_population(self):
        for group in ('aes-runner', 'aes-provider', 'aes-consumer', 'aes-packaged'):
            paths = set(self.registry['groups'][group]['paths'])
            self.assertTrue({'Cargo.toml', 'rust-toolchain.toml',
                             'scripts/repository/rust_toolchains.py'} <= paths, group)
            if group in ('aes-consumer', 'aes-packaged'):
                self.assertIn('scripts/ci/check-rust-version-matrix.sh', paths)
        consumer = aes_consumer_tests.consumer
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'downstream-matrix')
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-consumer.py', '--matrix'])
        self.assertIn('hkdf-public-api-matrix', check['inputs'])
        tools = self.registry['groups']['hkdf-public-api-matrix']['tools']
        self.assertEqual({(t['program'], t['toolchain']) for t in tools},
                         {(program, compiler) for compiler in consumer.MATRIX for program in ('cargo', 'rustc')})
        self.assertEqual(check['success']['unique_lines'], [consumer.MATRIX_MARKER] + [
            f'AES_DOWNSTREAM_HOST: {compiler} {route} {profile} 21 exact tests'
            for compiler in consumer.MATRIX for route in consumer.ROUTES for profile in ('debug', 'release')
        ] + [f'AES_DOWNSTREAM_TARGET: {compiler} {route} thumbv7em-none-eabi compile-only'
             for compiler in consumer.CURRENT_TOOLCHAINS for route in consumer.ROUTES] + consumer.FEATURE_MARKERS)

    def test_aes_timing_scope_and_full_input_closure(self):
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'timing-screen')
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-timing.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertIn(aes_timing_tests.timing.MARKER, check['success']['unique_lines'])
        self.assertTrue({'aes-build', 'aes-timing', 'aes-oracle', 'compiler', 'hash-core'} <= set(check['inputs']))
        paths = self.registry['groups']['aes-timing']['paths']
        for path in ('assurance/aes-timing/Cargo.toml', 'assurance/aes-timing/Cargo.lock',
                     'assurance/aes-timing/src', 'scripts/aes/check-aes-timing.py',
                     'scripts/aes/test-aes-timing.py', 'scripts/hmac/hmac_timing.py',
                     'scripts/hmac/hmac_verifiers.py', 'scripts/repository/facade_cargo_environment.py'):
            self.assertIn(path, paths)

    def test_aes_wide_timing_scope_and_full_input_closure(self):
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'wide-timing-screen')
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-wide-timing.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertEqual(check['success']['unique_lines'], ['Independent AES wide timing preflight: PASS',
                         aes_wide_timing_tests.timing.MARKER,
                         'Observation only; not constant-time, cache, cross-target or independent qualification'])
        self.assertTrue({'aes-build', 'aes-timing', 'aes-wide-timing', 'aes-oracle', 'compiler', 'hash-core'} <= set(check['inputs']))
        self.assertEqual(set(self.registry['groups']['aes-wide-timing']['paths']), {
            'scripts/aes/check-aes-wide-timing.py', 'scripts/aes/test-aes-wide-timing.py'})
        self.assertIn('assurance/aes-timing/src', self.registry['groups']['aes-timing']['paths'])
        self.assertIn('PYTHONOPTIMIZE', check['reject_environment'])
        self.assertGreaterEqual(check['log_bytes'], 4 * 1024 * 1024)

    def test_aes_proof_and_diagnostic_bindings(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'aes'}
        proof = checks['field-layout-proof']
        self.assertEqual(proof['command'], ['python3', 'scripts/aes/check-aes-kani.py'])
        self.assertEqual(proof['success']['unique_lines'], [aes_runner_tests.kani.MARKER])
        self.assertTrue({'kani-tools', 'kani-setup', 'aes-proof'} <= set(proof['inputs']))
        for name, version, tool in [('api-msrv', '1.90.0', 'hkdf-msrv'), ('api-current', '1.99.1', 'compiler')]:
            check = checks[name]
            self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-api.py', version])
            self.assertEqual(check['success']['unique_lines'], [f'AES_API_PASS: {version} 58 paired probes'])
            self.assertTrue({tool, 'aes-build', 'aes-runner'} <= set(check['inputs']))
        for group in ('aes-proof', 'aes-runner'):
            paths = self.registry['groups'][group]['paths']
            for path in ('scripts/aes/test-aes-runners.py', 'scripts/hmac/hmac_verifiers.py',
                         'scripts/repository/facade_cargo_environment.py'):
                self.assertIn(path, paths)
            self.assertTrue(all((ROOT / path).exists() for path in paths))

    def test_aes_nist_fixture_integrity_and_package_inclusion(self):
        directory = ROOT / 'crates/brynja-crypto/tests/fixtures/aes128'
        expected = {
            'ECBGFSbox128.rsp': '8fd29513660c25497cd7a491792b8d16bb209d1a176fa5294ec65d1e71db9b20',
            'ECBKeySbox128.rsp': '4e1f2d023fd7f1c23e9296c0ced224021c0dc83d6259099869e578daa54bbdec',
            'ECBVarKey128.rsp': 'f2af24115a5e5e3b1e050b9652ca49d8027632f0c663fb1db89ba22bd3878b1f',
            'ECBVarTxt128.rsp': '0f293b0d0b5958e67403b838f771f9bb78ed413bbce1ec62229331ca0a19b244',
        }
        self.assertEqual({p.name for p in directory.glob('*.rsp')}, set(expected))
        for name, digest in expected.items():
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)
        manifest = tomllib.loads((ROOT / 'crates/brynja-crypto/Cargo.toml').read_text())
        self.assertIn('tests/fixtures/aes128/*', manifest['package']['include'])
        self.assertIn('crates/brynja-crypto/tests/fixtures/aes128',
                      self.registry['groups']['aes-build']['paths'])

    def test_wide_aes_fixtures_and_package_inclusion(self):
        expected = {
            (192, 'ECBGFSbox192.rsp'): 'bee6349ecc3ab031db9b6effc3632f54ddd49287d27257693261972c35abb1db',
            (192, 'ECBKeySbox192.rsp'): '0e08371b787b8e1663f92c8941f4cb60d9afc558fd1f25c4b0e29e43772cfc38',
            (192, 'ECBVarKey192.rsp'): '4d6a3d6f8e4e5d6745f37b0c41191e25f029c32810e69288919d7e85a081944a',
            (192, 'ECBVarTxt192.rsp'): 'a41f30d494e25a2a6618d4dfd0ca0b33fe563fe1efeb8529134ab602ac2d9a28',
            (256, 'ECBGFSbox256.rsp'): '6669478d69cd45d4f64549bb3c78389a0fb01eae149d804a8cccc9713ea0d511',
            (256, 'ECBKeySbox256.rsp'): '323077de259a06dcb2abf389d4e60cd3399d8608e6253504b103a4ce68b08171',
            (256, 'ECBVarKey256.rsp'): 'ae2de0c7f11b8d52867db67a17521e8ef9eaa047febe22339ececb2d02c15329',
            (256, 'ECBVarTxt256.rsp'): '6541ad108a78256d6ddefe34283c3037112f893626daf7acfab9cca278196c1c',
        }
        manifest = tomllib.loads((ROOT / 'crates/brynja-crypto/Cargo.toml').read_text())
        for bits in (192, 256):
            relative = f'crates/brynja-crypto/tests/fixtures/aes{bits}'
            directory = ROOT / relative
            self.assertEqual({p.name for p in directory.iterdir()}, {'README.md'} | {n for (b, n) in expected if b == bits})
            self.assertIn(f'tests/fixtures/aes{bits}/*', manifest['package']['include'])
            self.assertIn(relative, self.registry['groups']['aes-build']['paths'])
        for (bits, name), digest in expected.items():
            path = ROOT / f'crates/brynja-crypto/tests/fixtures/aes{bits}' / name
            self.assertFalse(path.is_symlink())
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)

    def test_aes_mutation_and_codegen_scope(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'aes'}
        mutation = checks['mutation-controls']
        self.assertEqual(mutation['command'], ['python3', 'scripts/aes/check-aes-mutations.py'])
        self.assertEqual(mutation['success']['unique_lines'], [aes_runner_tests.mutation.MARKER] +
                         ['AES_MUTATION_REJECTED: ' + m[0] for m in aes_runner_tests.mutation.MUTATIONS] +
                         [aes_runner_tests.mutation.SCRATCH_MARKER])
        self.assertTrue({'aes-mutations', 'compiler', 'hash-core'} <= set(mutation['inputs']))
        self.assertIn('assurance/aes-avs/fixtures', self.registry['groups']['aes-mutations']['paths'])
        owner = checks['owner-dispatch']
        self.assertEqual(owner['command'], ['python3', 'scripts/aes/check-aes-owner-cleanup.py'])
        self.assertEqual(owner['platform'], 'linux-x86_64')
        self.assertTrue({'aes-owner-codegen', 'compiler', 'hkdf-msrv'} <= set(owner['inputs']))
        self.assertEqual(owner['success']['unique_lines'], [aes_runner_tests.owner.MARKER] +
                         [f'AES owner dispatch: PASS; Rust {compiler}; x86_64; panic={panic}; 7 probes; 12 rejected IR mutations'
                          for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        paths = self.registry['groups']['aes-owner-codegen']['paths']
        for helper in ('scripts/hkdf/hkdf_owner_codegen.py', 'scripts/hmac/hmac_engine_codegen.py',
                       'scripts/hmac/hmac_verifiers.py', 'scripts/repository/facade_cargo_environment.py'):
            self.assertIn(helper, paths)

    def test_aes_dataflow_review_scope(self):
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'dataflow-review')
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-dataflow.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertTrue({'aes-build', 'aes-dataflow', 'compiler', 'hkdf-msrv', 'hash-core'} <= set(check['inputs']))
        self.assertEqual(check['success']['unique_lines'], [aes_dataflow_tests.flow.MARKER] +
                         [f'AES dataflow: PASS; Rust {compiler}; panic={panic}; 11 helpers; {count} inverse machine instructions'
                          for compiler, count in (('1.90.0', 740), ('1.99.1', 749)) for panic in ('abort', 'unwind')] +
                         [f'AES machine review: PASS; Rust {compiler}; panic={panic}; 11 reviewed instruction streams'
                          for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        self.assertEqual(set(self.registry['groups']['aes-dataflow']['paths']), {
            'scripts/aes/check-aes-dataflow.py', 'scripts/aes/test-aes-dataflow.py',
            'scripts/aes/aes_machine_review.py', 'scripts/aes/machine-review.json',
            'docs/assurance/aes128-development.md', 'docs/assurance/aes-wide-development.md',
            'scripts/hmac/hmac_engine_codegen.py', 'scripts/hmac/hmac_verifiers.py',
            'scripts/repository/facade_cargo_environment.py'})
        self.assertIn('PYTHONOPTIMIZE', check['reject_environment'])

    def test_aes_operation_cleanup_scope(self):
        checks = [c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'operation-cleanup']
        self.assertEqual(len(checks), 1)
        check = checks[0]
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-operation-cleanup.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertTrue({'aes-operation-codegen', 'aes-build', 'compiler', 'hkdf-msrv', 'hash-core'} <= set(check['inputs']))
        self.assertEqual(check['success']['unique_lines'], [aes_runner_tests.operation.MARKER] +
                         [f'AES operation cleanup: PASS; Rust {compiler}; x86_64; panic={panic}; 7 scratch bodies; 3 explicit clears; 75 rejected IR mutations'
                          for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        paths = self.registry['groups']['aes-operation-codegen']['paths']
        for helper in ('scripts/aes/check-aes-operation-cleanup.py', 'scripts/aes/test-aes-runners.py',
                       'scripts/hmac/hmac_engine_codegen.py', 'scripts/hmac/hmac_engine_scratch.py',
                       'scripts/hmac/hmac_verifiers.py', 'scripts/repository/facade_cargo_environment.py'):
            self.assertIn(helper, paths)

    def test_aes_wide_operation_cleanup_scope(self):
        checks = [c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'wide-operation-cleanup']
        self.assertEqual(len(checks), 1)
        check = checks[0]
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-wide-operation-cleanup.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertEqual(check['category'], 'compiler')
        self.assertTrue({'aes-wide-operation-codegen', 'aes-build', 'compiler', 'hkdf-msrv', 'hash-core'} <= set(check['inputs']))
        self.assertEqual(check['success']['unique_lines'], [wide_operation_tests.wide.MARKER] +
                         [f'AES wide operation cleanup: PASS; Rust {compiler}; x86_64; panic={panic}; 14 scratch bodies; 4 explicit clears; 130 rejected IR mutations'
                          for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        self.assertEqual(set(self.registry['groups']['aes-wide-operation-codegen']['paths']), {
            'scripts/aes/check-aes-wide-operation-cleanup.py', 'scripts/aes/test-aes-wide-operation-cleanup.py',
            'scripts/aes/check-aes-operation-cleanup.py', 'scripts/hmac/hmac_engine_codegen.py',
            'scripts/hmac/hmac_engine_scratch.py', 'scripts/hmac/hmac_verifiers.py',
            'scripts/repository/facade_cargo_environment.py'})

    def test_aes_development_owner_scope(self):
        selected = [c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'owner-contract']
        self.assertEqual(len(selected), 1)
        check = selected[0]
        self.assertEqual(check['command'], ['python3', 'scripts/cryptography/test-aes-owner-contract.py'])
        self.assertEqual(check['success'], {'contains': ['Ran 24 tests in '], 'unique_lines': ['OK']})
        paths = self.registry['groups']['aes-owner-contract']['paths']
        for path in ('security/cryptographic-api-profile-policy.toml', 'verification/checks.toml',
                     'scripts/cryptography/aes_owner_contract.py', 'scripts/cryptography/rust_source_contract.py',
                     'scripts/cryptography/test-aes-owner-contract.py'):
            self.assertIn(path, paths)

    def test_hkdf_downstream_dynamic_checks_and_negative_controls(self):
        registry = copy.deepcopy(self.registry)
        for include in registry['includes']:
            registry['groups'].update(json.loads((ROOT / include).read_text())['groups'])
        hkdf_public_dynamic.validate(registry)
        hkdf_public_dynamic.negative_controls(registry)
        dynamic = [c for c in self.registry['checks']
                   if c['component'] in ('hkdf', 'legacy_hkdf') and c.get('category') in ('asan', 'miri')]
        self.assertEqual(len(dynamic), 13)

    def test_hkdf_optimized_checks_reuse_exact_existing_suites(self):
        selected = [c for c in self.registry['checks']
                    if c['component'] in ('hkdf', 'legacy_hkdf') and c.get('category') == 'optimized']
        self.assertEqual(len(selected), 4)
        self.assertEqual(self.registry['groups']['hkdf-optimized']['toml'],
                         {'Cargo.toml': ['profile.release']})
        for check in selected:
            original = next(c for c in self.registry['checks']
                            if c['component'] == check['component']
                            and c['id'] == check['id'].removeprefix('optimized-'))
            self.assertEqual([arg for arg in check['command'] if arg != '--release'], original['command'])
            self.assertEqual(check['command'].count('--release'), 1)
            self.assertEqual(set(check['inputs']), set(original['inputs']) | {'hkdf-optimized'})
            self.assertEqual(check['success'], original['success'])
            self.assertIn('CARGO_PROFILE_RELEASE_OPT_LEVEL', check['reject_environment'])
            self.assertIn('CARGO_PROFILE_RELEASE_LTO', check['reject_environment'])
            self.assertNotIn('--workspace', check['command'])
            self.assertNotIn('--all-features', check['command'])

    def test_hkdf_owner_compiler_checks_are_separate_and_scoped(self):
        for component, family, package in (
                ('hkdf', 'modern', 'brynja-crypto'),
                ('legacy_hkdf', 'legacy', 'brynja-legacy-hkdf')):
            check, = [c for c in self.registry['checks']
                      if c['component'] == component and c['id'] == 'owner-dispatch']
            self.assertEqual(check['command'],
                             ['python3', 'scripts/hkdf/check-hkdf-owner-cleanup.py', family])
            self.assertEqual(check['category'], 'compiler')
            self.assertTrue({'compiler', 'hkdf-msrv', 'hkdf-owner-codegen'} <= set(check['inputs']))
            paths = {p for group in check['inputs'] for p in self.registry['groups'][group].get('paths', [])}
            for dependency in CLOSURES[package] | {package}:
                self.assertIn(f'crates/{dependency}/src', paths)
            self.assertIn('assurance/hkdf-owner-cleanup/Cargo.lock', paths)
            self.assertEqual(len(check['success']['contains']), 5)
            for compiler in ('1.90.0', '1.99.1'):
                for panic in ('abort', 'unwind'):
                    self.assertTrue(any(f'Rust {compiler}; x86_64; panic={panic};' in signal
                                        for signal in check['success']['contains']))

    def test_hkdf_operation_compiler_checks_are_separate_and_scoped(self):
        for component, family, package, consumers, mutations in (
                ('hkdf', 'modern', 'brynja-crypto', 24, 180),
                ('legacy_hkdf', 'legacy', 'brynja-legacy-hkdf', 3, 25)):
            check, = [c for c in self.registry['checks']
                      if c['component'] == component and c['id'] == 'operation-scratch']
            self.assertEqual(check['command'],
                             ['python3', 'scripts/hkdf/check-hkdf-operation-cleanup.py', family])
            self.assertEqual(check['category'], 'compiler')
            self.assertTrue({'compiler', 'hkdf-msrv', 'hkdf-operation-codegen'} <= set(check['inputs']))
            paths = {p for group in check['inputs'] for p in self.registry['groups'][group].get('paths', [])}
            for dependency in CLOSURES[package] | {package}:
                self.assertIn(f'crates/{dependency}/src', paths)
            self.assertIn('scripts/hmac/hmac_engine_scratch.py', paths)
            if family == 'modern':
                self.assertIn('assurance/hkdf-operation-cleanup/Cargo.lock', paths)
                self.assertIn('assurance/hkdf-operation-cleanup/src', paths)
            else:
                self.assertIn('hkdf-optimized', check['inputs'])
            signals = check['success']['contains']
            self.assertEqual(len(signals), 5)
            for compiler in ('1.90.0', '1.99.1'):
                for panic in ('abort', 'unwind'):
                    self.assertIn(f'HKDF {family} operation scratch: PASS; Rust {compiler}; x86_64; '
                                  f'panic={panic}; {consumers} consumers; {mutations} rejected mutations', signals)

    def test_hkdf_timing_screens_are_diagnostics_with_exact_populations(self):
        for component, family, package, count in (
                ('hkdf', 'modern', 'brynja-crypto', 36),
                ('legacy_hkdf', 'legacy', 'brynja-legacy-hkdf', 5)):
            check, = [c for c in self.registry['checks']
                      if c['component'] == component and c['id'] == 'timing-screen']
            self.assertEqual(check['command'], ['python3', 'scripts/hkdf/check-hkdf-timing.py', family])
            self.assertEqual(check['category'], 'timing')
            self.assertEqual(check['platform'], 'linux-x86_64')
            paths = {p for group in check['inputs'] for p in self.registry['groups'][group].get('paths', [])}
            for dependency in CLOSURES[package] | {package}:
                self.assertIn(f'crates/{dependency}/src', paths)
            self.assertIn('assurance/hkdf-timing/Cargo.lock', paths)
            self.assertIn('scripts/hmac/hmac_timing.py', paths)
            self.assertIn('Independent HKDF timing preflight: PASS', check['success']['unique_lines'])
            self.assertIn(f'HKDF {family} timing screen: {count} campaigns; 512 pairs; 4 repetitions; zero alarms',
                          check['success']['unique_lines'])
            self.assertIn('not constant-time', check['establishes'])
            self.assertIn('No automatic retry', check['establishes'])

    def test_hkdf_dynamic_bindings_and_negative_controls(self):
        hkdf_dynamic.validate(self.registry, CLOSURES)
        hkdf_dynamic.negative_controls(self.registry, CLOSURES)

    def test_hkdf_private_encoder_keeps_wire_and_public_boundary_coverage(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'hkdf'}
        prefix = ['cargo', '+1.99.1', 'test', '--locked', '--offline', '-p',
                  'brynja-crypto', '--no-default-features']
        for name, selector, count in (
                ('parameters', ['--lib', 'hkdf::parameters::tests::'], 6),
                ('label-aliasing', ['--doc', 'hkdf::parameters::Tls13Label'], 2)):
            check = checks[name]
            self.assertEqual(check['command'], prefix + selector)
            self.assertEqual(check['success']['minimum_tests'], count)
            self.assertEqual(check['success']['exact_tests'], count)
            self.assertIn(f'test result: ok. {count} passed; 0 failed; 0 ignored;',
                          check['success']['contains'])
            self.assertIn('hkdf-composition', check['inputs'])
        self.assertEqual(self.registry['groups']['hkdf-parameters']['paths'],
                         ['crates/brynja-crypto/src/hkdf/parameter_tests.rs'])

    def test_removed_hkdf_integration_harness_does_not_return(self):
        # Inspect the filesystem, not git's index: ignored/untracked leftovers
        # are also auto-discovered by Cargo and can break tests and Clippy.
        obsolete = ROOT / 'crates/brynja-crypto/tests/hkdf_parameters.rs'
        self.assertFalse(obsolete.exists() or obsolete.is_symlink(),
                         'Remove the obsolete external encoder harness; its six tests live in src/hkdf/parameter_tests.rs')

    def test_label_doctests_do_not_claim_diagnostic_specific_evidence(self):
        check = next(c for c in self.registry['checks']
                     if (c['component'], c['id']) == ('hkdf', 'label-aliasing'))
        self.assertIn('assert only', check['establishes'])
        self.assertIn('Stable rustdoc does not verify', check['establishes'])
        self.assertIn('unrelated compile errors', check['establishes'])

    def test_missing_transitive_source_and_harness_are_rejected(self):
        for group in ('hash-core', 'md5-api', 'hkdf-parameters'):
            changed = copy.deepcopy(self.registry)
            changed['groups'][group]['paths'] = []
            with self.assertRaises(AssertionError):
                validate(changed)

    def test_zero_population_or_wrong_marker_is_rejected(self):
        for field, value in (('minimum_tests', 0), ('contains', ['test not_a_test ... ok'])):
            changed = copy.deepcopy(self.registry)
            check = next(c for c in changed['checks'] if c.get('category', 'portable') == 'portable')
            check['success'][field] = value
            with self.assertRaises(AssertionError):
                validate(changed)

    def test_facade_fixture_versions_follow_actual_local_package(self):
        version = tomllib.loads((ROOT / 'crates/brynja/Cargo.toml').read_text())['package']['version']
        for path in (ROOT / 'assurance').glob('*/Cargo.toml'):
            doc = tomllib.loads(path.read_text())
            dependency = doc.get('dependencies', {}).get('brynja', {})
            if isinstance(dependency, dict) and dependency.get('path'):
                assert dependency.get('version', '=' + version) == '=' + version, str(path)


if __name__ == '__main__':
    unittest.main()
