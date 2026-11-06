"""AI service for generating fix suggestions with an OpenAI-compatible LLM."""

from typing import Optional, Dict, Any, List, Tuple
from difflib import unified_diff
import asyncio
import json
import re

from config import Settings
from services.llm_client import get_llm_client
from models.schemas import FixCategory
from services.dependency_name_guard import (
    unsafe_package_json_changes,
    validate_single_package_json_fix,
)

# Maximum characters for file content to avoid token limits
# Large-context models accept ~200k tokens;
# ~4 chars per token = ~800k chars max, but leave room for prompt and response
# For code scanning, we need full file context, so use a higher limit
MAX_FILE_CONTENT_CHARS = 500_000  # Increased to allow larger files
MAX_FILE_CONTENT_CHARS_CODE_SCANNING = 500_000  # Full file for code scanning issues

class AIService:
    """Service for AI-powered fix generation through the configured LLM endpoint."""

    def __init__(self, settings: Settings):
        self.settings = settings
        # None when LLM_API_KEY / LLM_MODEL are not set (AI features disabled).
        self.client = get_llm_client(settings)
    
    def _truncate_content(
        self,
        content: str,
        file_path: str,
        package_name: Optional[str] = None,
        max_chars: int = MAX_FILE_CONTENT_CHARS,
        issue_type: Optional[str] = None,
        line_number: Optional[int] = None,
    ) -> tuple[str, bool]:
        """
        Truncate file content to fit within token limits.
        Returns (truncated_content, was_truncated).
        
        For dependency files, tries to keep relevant sections.
        For code scanning issues, uses a higher limit to preserve full file context.
        """
        # For code scanning issues, use higher limit to preserve full context
        if issue_type == "code_scanning":
            max_chars = MAX_FILE_CONTENT_CHARS_CODE_SCANNING
        
        if len(content) <= max_chars:
            return content, False
        
        # For dependency files, try to extract relevant section
        if file_path.endswith(("package.json", "package-lock.json", "yarn.lock")):
            return self._extract_dependency_section(content, package_name, max_chars)
        
        if file_path.endswith(("requirements.txt", "Pipfile", "Pipfile.lock", "poetry.lock")):
            return self._extract_python_dependency(content, package_name, max_chars)
        
        # For code scanning, try to include context around the issue line if available
        if issue_type == "code_scanning" and line_number:
            # If we have a line number, show context around that line instead of truncating from the start
            lines = content.split("\n")
            if len(lines) > 0:
                # For very large files, use a larger context window (400 lines = ~20-40k chars typically)
                # This gives enough context while keeping the response manageable
                context_lines = 400 if len(content) > 100000 else 200
                start_line = max(0, line_number - context_lines - 1)  # -1 because line numbers are 1-indexed
                end_line = min(len(lines), line_number + context_lines)
                
                context_content = "\n".join(lines[start_line:end_line])
                # If context fits within max_chars, use it
                if len(context_content) <= max_chars:
                    header = f"[Showing context around line {line_number} (lines {start_line + 1}-{end_line} of {len(lines)} total)]\n\n"
                    return header + context_content, True
                else:
                    # Context is still too large, reduce it
                    # Try to fit within max_chars by reducing context_lines
                    target_chars = max_chars - 200  # Leave room for header
                    avg_line_length = len(context_content) / (end_line - start_line) if (end_line - start_line) > 0 else 100
                    max_lines = int(target_chars / avg_line_length) if avg_line_length > 0 else 200
                    context_lines = min(context_lines, max_lines // 2)
                    start_line = max(0, line_number - context_lines - 1)
                    end_line = min(len(lines), line_number + context_lines)
                    context_content = "\n".join(lines[start_line:end_line])
                    header = f"[Showing context around line {line_number} (lines {start_line + 1}-{end_line} of {len(lines)} total)]\n\n"
                    return header + context_content, True
        
        # For code scanning without line number, or if context extraction didn't work
        if issue_type == "code_scanning":
            # For very large files, we still need to truncate, but try to keep more context
            # Take the full content if it fits, otherwise truncate but warn the AI
            if len(content) > max_chars:
                # For code scanning, prefer to keep the full file if possible
                # If it's still too large, truncate but warn the AI
                truncated = content[:max_chars]
                truncation_note = f"\n\n... [FILE TRUNCATED - showing first {max_chars:,} characters of {len(content):,} total. The file is very large and has been truncated. Please provide fixes that work with the visible portion.] ..."
                return truncated + truncation_note, True
        
        # For other files, truncate with context around the issue
        # Take first portion + note about truncation
        truncated = content[:max_chars]
        truncation_note = f"\n\n... [FILE TRUNCATED - showing first {max_chars:,} characters of {len(content):,} total] ..."
        return truncated + truncation_note, True
    
    def _extract_dependency_section(
        self,
        content: str,
        package_name: Optional[str],
        max_chars: int,
    ) -> tuple[str, bool]:
        """Extract relevant section from package.json or lock files."""
        if not package_name:
            # No package name, just truncate
            return content[:max_chars] + "\n\n... [TRUNCATED] ...", True
        
        lines = content.split("\n")
        relevant_lines = []
        in_relevant_section = False
        brace_depth = 0
        
        for i, line in enumerate(lines):
            # Check if this line contains the package name
            if package_name in line:
                # Include some context before
                start = max(0, i - 5)
                relevant_lines.extend(lines[start:i])
                in_relevant_section = True
                brace_depth = line.count("{") - line.count("}")
            
            if in_relevant_section:
                relevant_lines.append(line)
                brace_depth += line.count("{") - line.count("}")
                
                # End section when braces balance out
                if brace_depth <= 0 and len(relevant_lines) > 5:
                    # Add some context after
                    end = min(len(lines), i + 5)
                    relevant_lines.extend(lines[i+1:end])
                    break
        
        if relevant_lines:
            result = "\n".join(relevant_lines)
            if len(result) <= max_chars:
                return f"[EXTRACTED RELEVANT SECTION for {package_name}]\n\n{result}", True
        
        # Fallback to truncation
        return content[:max_chars] + "\n\n... [TRUNCATED] ...", True
    
    def _extract_python_dependency(
        self,
        content: str,
        package_name: Optional[str],
        max_chars: int,
    ) -> tuple[str, bool]:
        """Extract relevant section from Python dependency files."""
        if not package_name:
            return content[:max_chars] + "\n\n... [TRUNCATED] ...", True
        
        lines = content.split("\n")
        relevant_lines = []
        
        for i, line in enumerate(lines):
            if package_name.lower() in line.lower():
                # Include context around the package
                start = max(0, i - 2)
                end = min(len(lines), i + 3)
                relevant_lines.extend(lines[start:end])
                relevant_lines.append("...")
        
        if relevant_lines:
            result = "\n".join(relevant_lines)
            if len(result) <= max_chars:
                return f"[EXTRACTED RELEVANT SECTION for {package_name}]\n\n{result}", True
        
        return content[:max_chars] + "\n\n... [TRUNCATED] ...", True
    
    def _check_package_in_manifest(
        self,
        manifest_content: str,
        package_name: Optional[str],
    ) -> Tuple[bool, str]:
        """
        Check if a package is a direct dependency in a manifest file.
        Returns (is_direct_dependency, formatted_context_string).
        The context string can be injected into AI prompts.
        """
        if not package_name or not manifest_content:
            return False, ""

        try:
            manifest = json.loads(manifest_content)
            all_deps: Dict[str, str] = {}
            all_deps.update(manifest.get("dependencies", {}))
            all_deps.update(manifest.get("devDependencies", {}))
            all_deps.update(manifest.get("peerDependencies", {}))

            is_direct = package_name in all_deps

            lines = []
            if is_direct:
                current_ver = all_deps[package_name]
                lines.append(
                    f"✅ `{package_name}` IS a direct dependency "
                    f"(currently `{current_ver}`). Upgrade it directly."
                )
            else:
                lines.append(
                    f"⚠️ `{package_name}` is NOT listed in dependencies, "
                    f"devDependencies, or peerDependencies of this file. "
                    f"It is a **transitive dependency** brought in by one of the packages below."
                )
                lines.append("")
                lines.append("**All direct dependencies in this manifest:**")
                for section in ("dependencies", "devDependencies"):
                    section_deps = manifest.get(section, {})
                    if section_deps:
                        lines.append(f"\n`{section}`:")
                        for dep, ver in sorted(section_deps.items()):
                            lines.append(f"  - `{dep}`: `{ver}`")

            return is_direct, "\n".join(lines)
        except (json.JSONDecodeError, Exception):
            return False, ""

    def _check_python_package_in_manifest(
        self,
        manifest_content: str,
        package_name: Optional[str],
        file_path: str = "",
    ) -> Tuple[bool, str]:
        """Check if a Python package is a direct dependency in a Pipfile/requirements/pyproject."""
        if not package_name or not manifest_content:
            return False, ""

        name_lower = package_name.lower()
        is_direct = bool(re.search(rf"(?i)(^|\W){re.escape(name_lower)}(\W|==|>=|~=|$)", manifest_content, re.MULTILINE))
        if is_direct:
            return True, f"✅ `{package_name}` IS a direct dependency. Upgrade it directly."
        return False, (
            f"⚠️ `{package_name}` is NOT a direct dependency in this file. "
            f"It is a transitive dependency. Identify which direct dependency above brings it in."
        )

    async def analyze_issue(
        self,
        issue_type: str,
        title: str,
        description: str,
        file_content: str = "",
        file_path: str = "",
        package_name: Optional[str] = None,
        vulnerable_version: Optional[str] = None,
        patched_version: Optional[str] = None,
        regenerate: bool = False,
        user_instructions: Optional[str] = None,
        repository_tree: Optional[str] = None,
        line_number: Optional[int] = None,
        is_lock_file_source: bool = False,
    ) -> Dict[str, Any]:
        """
        Analyze a security issue and generate a fix suggestion.
        
        Args:
            regenerate: If True, the AI will try to generate a different/alternative fix.
            user_instructions: Optional user-provided instructions for how to fix the issue.
            repository_tree: Optional file structure of the repository for context.
        """
        if not self.client:
            return {"error": "AI service not configured"}
        
        # Truncate file content if too large (pass issue_type and line_number for context)
        truncated_content, was_truncated = self._truncate_content(
            file_content, file_path, package_name, issue_type=issue_type, line_number=line_number
        )
        
        # Build context for the AI (using truncated content)
        if issue_type == "dependabot":
            prompt = self._build_dependabot_prompt(
                title, description, truncated_content, file_path,
                package_name, vulnerable_version, patched_version,
                was_truncated, is_lock_file_source=is_lock_file_source,
                original_manifest_content=file_content,
            )
            category = FixCategory.dependency_update
        elif issue_type == "secret_scanning":
            prompt = self._build_secret_prompt(
                title, description, truncated_content, file_path,
                was_truncated
            )
            category = FixCategory.secret_removal
        else:  # code_scanning
            prompt = self._build_code_prompt(
                title, description, truncated_content, file_path,
                was_truncated
            )
            category = FixCategory.code_fix
        
        # Add user-provided instructions if any (prioritize user instructions)
        if user_instructions:
            prompt += f"""

## ⚠️ CRITICAL: USER-SPECIFIED INSTRUCTIONS
The user has explicitly requested the following changes/approach for this fix:

{user_instructions}

**YOU MUST FOLLOW THESE INSTRUCTIONS PRECISELY.** These instructions take priority over any default approach.
"""
        
        # Add regeneration instructions if regenerating
        if regenerate:
            if user_instructions:
                prompt += """

## IMPORTANT: Regeneration Request
The previous fix suggestion was not satisfactory. The user has provided specific instructions above that you MUST follow.
"""
            else:
                prompt += """

## IMPORTANT: Regeneration Request
The previous fix suggestion was not satisfactory. Please:
1. Try a DIFFERENT approach to fix this vulnerability
2. Be more careful and precise with your fix
3. Make MINIMAL changes - only modify what's absolutely necessary
4. Double-check that you're not removing or replacing unrelated code
5. If updating a version, ensure you only change the version number, not the entire file
6. Provide a clearer explanation of what you changed and why
"""
        
        # Add repository structure for context
        if repository_tree:
            prompt += f"""

## Repository Structure (for context)
The following shows the project's file structure to help understand the codebase:
```
{repository_tree}
```

This structure helps identify:
- The type of project (React, Node.js, Python, etc.)
- Where dependencies are managed
- The overall architecture and organization
- Related files that might be affected by the fix
- The correct location and format for dependency updates
"""
        
        try:
            # For code scanning issues with large files, we need more tokens for the response
            # Estimate: ~4 chars per token, so 124k chars = ~31k tokens
            # Use much higher max_tokens for code scanning to allow complete file responses
            # Large-context models support up to ~200k tokens total, so we can use a high value
            # Determine if we need streaming based on file size
            file_size = len(file_content)
            truncated_size = len(truncated_content)
            is_large_file = file_size > 50000  # Files larger than 50k chars
            is_very_large_file = file_size > 100000  # Files larger than 100k chars
            
            if issue_type == "code_scanning" and is_very_large_file:
                # For very large files (>100k chars), we need significantly more tokens
                # If file was truncated, estimate tokens needed for truncated content + some buffer
                # If not truncated, estimate based on full file size
                # Use ~4 chars per token, add 50% buffer for safety
                if was_truncated:
                    # Estimate tokens needed for truncated content
                    estimated_tokens = int((truncated_size * 1.5) / 4)
                else:
                    # Estimate tokens needed for full file
                    estimated_tokens = int((file_size * 1.5) / 4)
                
                # Cap at 50k tokens to avoid timeouts (200k chars response max)
                # Streaming is required for requests that may take longer than 10 minutes
                max_response_tokens = min(estimated_tokens, 50000)
                use_streaming = True
                print(f"📊 [AI Service] Very large file detected ({file_size:,} chars, truncated: {was_truncated}, truncated size: {truncated_size:,} chars). Using {max_response_tokens:,} max tokens with streaming.")
            elif issue_type == "code_scanning" and is_large_file:
                # For large files (50k-100k chars), use moderate token limit with streaming
                # 16k tokens should handle files up to ~64k chars and complete in reasonable time
                # Streaming is required for requests that may take longer than 10 minutes
                max_response_tokens = 16384
                use_streaming = True
            elif issue_type == "code_scanning":
                # For smaller code scanning files, use moderate token limit
                max_response_tokens = 16384
                use_streaming = False
            else:
                max_response_tokens = 4096
                use_streaming = False
            
            if use_streaming:
                # Use streaming for long requests
                # Run streaming in a thread to prevent blocking the event loop
                print(f"🔄 [AI Service] Starting streaming response (max_tokens: {max_response_tokens:,})...")
                
                def _stream_response():
                    """Synchronous streaming function to run in thread pool."""
                    response_text = ""
                    chunk_count = 0
                    stream = self.client.chat.completions.create(
                        model=self.settings.llm_model,
                        max_tokens=max_response_tokens,
                        messages=[
                            {
                                "role": "user",
                                "content": prompt,
                            }
                        ],
                        stream=True,
                    )
                    for chunk in stream:
                        if not chunk.choices:
                            continue
                        delta = chunk.choices[0].delta.content
                        if delta:
                            response_text += delta
                            chunk_count += 1
                            if chunk_count % 100 == 0:
                                print(f"📥 [AI Service] Received {chunk_count} chunks, {len(response_text):,} characters so far...")
                    return response_text, chunk_count
                
                # Run streaming in a thread to prevent blocking the event loop
                # This allows other requests to be processed while streaming
                try:
                    # Use asyncio.to_thread if available (Python 3.9+)
                    response_text, chunk_count = await asyncio.to_thread(_stream_response)
                except AttributeError:
                    # Fallback for Python < 3.9
                    loop = asyncio.get_event_loop()
                    response_text, chunk_count = await loop.run_in_executor(None, _stream_response)
                
                print(f"✅ [AI Service] Streaming complete. Received {chunk_count} chunks, total response: {len(response_text):,} characters")
            else:
                # Non-streaming for shorter requests (run in thread to avoid blocking event loop)
                completion = await asyncio.to_thread(
                    self.client.chat.completions.create,
                    model=self.settings.llm_model,
                    max_tokens=max_response_tokens,
                    messages=[
                        {
                            "role": "user",
                            "content": prompt,
                        }
                    ],
                )
                response_text = completion.choices[0].message.content or ""
            
            # Parse the response
            ai_fix_content, explanation, has_breaking_changes, breaking_details = self._parse_response(response_text, file_content)
            
            # For dependency updates, apply the fix to the original content
            # instead of replacing the entire file
            if issue_type == "dependabot" and package_name:
                root_package, override_used = self._parse_dependabot_metadata(response_text)
                fixed_content = self._apply_dependency_fix(
                    file_content, ai_fix_content, package_name, patched_version,
                    root_package=root_package,
                )
                if (file_path or "").endswith("package.json"):
                    v_ok, v_err = validate_single_package_json_fix(
                        file_content, fixed_content, package_name or ""
                    )
                    if not v_ok:
                        return {"error": v_err}
            else:
                fixed_content = ai_fix_content
                
                # For code scanning issues, validate that we got the complete file
                # If the fixed content is significantly smaller than original, the AI likely only returned a snippet
                if issue_type == "code_scanning" and not was_truncated:
                    original_size = len(file_content)
                    fixed_size = len(fixed_content)
                    # If fixed content is less than 50% of original, it's likely incomplete
                    if fixed_size < original_size * 0.5 and original_size > 1000:
                        return {
                            "error": f"AI response appears incomplete. Original file: {original_size:,} characters, AI returned: {fixed_size:,} characters. The AI may have only returned a snippet instead of the complete file. Please try regenerating the fix."
                        }
            
            # Every fix (not only Dependabot ones) that rewrites a package.json gets the
            # scripts / non-registry source check.
            if (file_path or "").endswith("package.json") and not (
                issue_type == "dependabot" and package_name
            ):
                unsafe = unsafe_package_json_changes(file_content, fixed_content)
                if unsafe:
                    return {"error": unsafe}

            # Generate diff
            diff = self._generate_diff(file_content, fixed_content, file_path)
            
            # Check if no changes are needed (content is identical or diff is empty)
            no_changes_needed = (
                fixed_content.strip() == file_content.strip() or
                not diff.strip() or
                "no change" in explanation.lower() or
                "already" in explanation.lower() and ("patched" in explanation.lower() or "fixed" in explanation.lower() or "includes" in explanation.lower())
            )
            
            # If no changes are needed but explanation claims changes were made, update explanation
            if no_changes_needed and (
                "added" in explanation.lower() or 
                "updated" in explanation.lower() or 
                "changed" in explanation.lower() or
                "modified" in explanation.lower()
            ):
                # The AI claimed to make changes but didn't actually change anything
                # Update explanation to clarify no code changes are needed
                explanation = (
                    "No code changes are required for this file. " +
                    "The vulnerability may already be addressed through transitive dependencies, " +
                    "or the fix needs to be applied in a different file (e.g., package.json for npm overrides). " +
                    "Please review the vulnerability details and apply the fix manually if needed."
                )
            
            # Determine if review is required - always require review for breaking changes
            requires_review = self._requires_review(category, fixed_content, file_content) or has_breaking_changes
            
            return {
                "fixed_content": fixed_content,
                "diff": diff,
                "explanation": explanation,
                "category": category,
                "requires_review": requires_review,
                "has_breaking_changes": has_breaking_changes,
                "breaking_details": breaking_details,
                "no_changes_needed": no_changes_needed,
            }
            
        except Exception as e:
            # Log comprehensive error details from the LLM endpoint
            import traceback
            import json

            error_type = type(e).__name__
            error_message = str(e)
            error_traceback = traceback.format_exc()

            # Log basic error info
            print(f"❌ [AI Service] Error calling the LLM endpoint")
            print(f"❌ [AI Service] Error type: {error_type}")
            print(f"❌ [AI Service] Error message: {error_message}")
            
            # Get the underlying exception if it exists (APIConnectionError wraps the real error)
            underlying_error = None
            if hasattr(e, '__cause__') and e.__cause__:
                underlying_error = f"{type(e.__cause__).__name__}: {str(e.__cause__)}"
                print(f"❌ [AI Service] Exception cause: {underlying_error}")
            elif hasattr(e, '__context__') and e.__context__:
                underlying_error = f"{type(e.__context__).__name__}: {str(e.__context__)}"
                print(f"❌ [AI Service] Exception context: {underlying_error}")
            
            # Log all available attributes from the OpenAI SDK error
            print(f"❌ [AI Service] Error attributes:")
            for attr in dir(e):
                if not attr.startswith('_'):
                    try:
                        value = getattr(e, attr)
                        # Skip methods and very large objects
                        if not callable(value):
                            # Try to serialize if it's a simple type
                            if isinstance(value, (str, int, float, bool, type(None))):
                                print(f"  - {attr}: {value}")
                            elif isinstance(value, dict):
                                print(f"  - {attr}: {json.dumps(value, indent=2, default=str)}")
                            elif isinstance(value, (list, tuple)):
                                print(f"  - {attr}: {list(value)[:5]}..." if len(value) > 5 else f"  - {attr}: {list(value)}")
                            else:
                                print(f"  - {attr}: {type(value).__name__} (value: {str(value)[:200]})")
                    except Exception as attr_error:
                        print(f"  - {attr}: <error accessing: {attr_error}>")
            
            # Check for specific OpenAI SDK error attributes
            if hasattr(e, 'response'):
                print(f"❌ [AI Service] HTTP Response object present")
                try:
                    response = e.response
                    if hasattr(response, 'status_code'):
                        print(f"  - Status code: {response.status_code}")
                    if hasattr(response, 'headers'):
                        print(f"  - Headers: {dict(response.headers)}")
                    if hasattr(response, 'text'):
                        print(f"  - Response text: {response.text[:500]}")
                    if hasattr(response, 'json'):
                        try:
                            print(f"  - Response JSON: {json.dumps(response.json(), indent=2)}")
                        except:
                            pass
                except Exception as resp_error:
                    print(f"  - Error accessing response: {resp_error}")
            
            if hasattr(e, 'status_code'):
                print(f"❌ [AI Service] Status code: {e.status_code}")
            
            if hasattr(e, 'request_id'):
                print(f"❌ [AI Service] Request ID: {e.request_id}")
            
            if hasattr(e, 'body'):
                print(f"❌ [AI Service] Error body: {e.body}")
            
            if hasattr(e, 'headers'):
                print(f"❌ [AI Service] Error headers: {e.headers}")
            
            # Log full traceback
            print(f"❌ [AI Service] Full traceback:\n{error_traceback}")
            
            # Provide more helpful error messages based on error type
            if "timeout" in error_message.lower() or "timed out" in error_message.lower():
                return {"error": f"Request timeout: The AI service took too long to respond. This may be due to a large file or high API load. Please try again."}
            elif "connection" in error_message.lower() or "connect" in error_message.lower():
                return {"error": f"Connection error: Unable to reach the AI service. This may be a temporary network issue. Please try again in a few moments."}
            elif "rate limit" in error_message.lower() or "429" in error_message:
                return {"error": f"Rate limit exceeded: Too many requests to the AI service. Please wait a moment and try again."}
            elif "401" in error_message or "403" in error_message or "authentication" in error_message.lower():
                return {"error": f"Authentication error: Invalid API credentials. Please contact support."}
            else:
                # Return the original error message, but make it more user-friendly
                return {"error": f"AI service error: {error_message}"}
    
    def _check_major_version_change(
        self,
        vulnerable_version: Optional[str],
        patched_version: Optional[str],
    ) -> str:
        """Check if this is a major version change and return a warning."""
        import re
        
        if not vulnerable_version or not patched_version:
            return ""
        
        # Extract major versions
        def get_major(version_str: str) -> Optional[int]:
            # Remove operators like >=, ^, ~, etc.
            clean = re.sub(r'^[^0-9]*', '', version_str)
            match = re.match(r'(\d+)', clean)
            return int(match.group(1)) if match else None
        
        vuln_major = get_major(vulnerable_version)
        patch_major = get_major(patched_version)
        
        if vuln_major is not None and patch_major is not None:
            if patch_major > vuln_major:
                return f"""
## ⚠️ MAJOR VERSION CHANGE DETECTED
This is a **MAJOR version upgrade** from v{vuln_major}.x to v{patch_major}.x.
Major version changes often include **BREAKING CHANGES** that may require code modifications.
You MUST analyze potential breaking changes before applying this fix.
"""
        
        return ""
    
    def _build_dependabot_prompt(
        self,
        title: str,
        description: str,
        file_content: str,
        file_path: str,
        package_name: Optional[str],
        vulnerable_version: Optional[str],
        patched_version: Optional[str],
        was_truncated: bool = False,
        is_lock_file_source: bool = False,
        original_manifest_content: str = "",
    ) -> str:
        """Build prompt for Dependabot vulnerabilities."""
        # Check if this is a lock file (shouldn't be edited directly)
        is_lock_file = any(lock in file_path.lower() for lock in [
            "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
            "pipfile.lock", "poetry.lock", "composer.lock",
            "gemfile.lock", "cargo.lock", "go.sum",
        ])
        
        if is_lock_file:
            # For lock files, we need to update the manifest file instead
            manifest_map = {
                "package-lock.json": "package.json",
                "yarn.lock": "package.json",
                "pnpm-lock.yaml": "package.json",
                "pipfile.lock": "Pipfile",
                "poetry.lock": "pyproject.toml",
                "composer.lock": "composer.json",
                "gemfile.lock": "Gemfile",
                "cargo.lock": "Cargo.toml",
                "go.sum": "go.mod",
            }
            manifest_file = "package.json"  # default
            for lock, manifest in manifest_map.items():
                if lock in file_path.lower():
                    manifest_file = manifest
                    break
            
            # Detect if this is a major version change
            major_version_warning = self._check_major_version_change(vulnerable_version, patched_version)

            if "go.sum" in file_path.lower():
                return f"""You are a security expert helping fix a Go module dependency vulnerability.

## Vulnerability Details
- **Title**: {title}
- **Module / package**: {package_name or "Unknown"}
- **Vulnerable Version**: {vulnerable_version or "Unknown"}
- **Patched Version**: {patched_version or "Unknown"}

## Description
{description}

## Important Context
The issue was reported against **`go.sum`**, which is a **generated lock/checksum file**. You must **never** edit `go.sum` by hand (that causes broken checksum lines, stray whitespace, and invalid PRs).

Fix the vulnerability by changing **`go.mod`** only. Do **not** include `go.sum` in your response.

{major_version_warning}

## Correct workflow (what humans and CI must run after `go.mod` changes)
The only reliable way to update a Go dependency and refresh `go.sum` is the toolchain, in this order:

1. **`go get <module>@<version>`** (or `go get <module>` to take the latest compatible version), **then**
2. **`go mod tidy`**

Example: `go get golang.org/x/net@v0.33.0 && go mod tidy`

Always run **`go mod tidy`** after **`go get`**. It prunes unused modules, adds missing checksums, and normalizes `go.sum` formatting so you avoid whitespace-only diff noise and inconsistent checksum blocks.

Do **not** suggest editing `go.sum` directly. Do **not** paste synthetic `go.sum` content.

## Strategy
1. If the vulnerable module is a **direct** `require` in `go.mod`, bump it to a patched version.
2. If it is **transitive**, prefer bumping the **direct** module that pulls it in to a release that uses a safe version of the dependency (same idea as upgrading a root npm package).
3. Use `replace` or `exclude` only as a last resort and explain why.

## Task
Produce the **complete updated `go.mod`** file content (full file, not a diff).

## Response Format
---FIXED_CONTENT---
[Complete fixed go.mod file content — only go.mod, never go.sum]
---ROOT_PACKAGE---
[Direct module whose version you changed to fix the issue, or the module you upgraded to pull in a safe transitive; or "N/A"]
---OVERRIDE_USED---
[NO — Go uses `replace`/`exclude` sparingly; say YES only if you used `replace`/`exclude`]
---BREAKING_CHANGES---
[YES or NO]
---BREAKING_DETAILS---
[If YES: details. If NO: "No breaking changes expected"]
---EXPLANATION---
[Explain the fix. Remind the maintainer to run `go get … && go mod tidy` locally if they need to regenerate `go.sum` outside this PR workflow.]
"""

            return f"""You are a security expert helping fix a dependency vulnerability.

## Vulnerability Details
- **Title**: {title}
- **Package**: {package_name or "Unknown"}
- **Vulnerable Version**: {vulnerable_version or "Unknown"}
- **Patched Version**: {patched_version or "Unknown"}

## Description
{description}

## Important Context
The vulnerability was detected in `{file_path}` which is a **lock file**.
Lock files should NOT be edited directly - they are auto-generated.

To fix this vulnerability, you need to update `{manifest_file}` instead.
{major_version_warning}

## 🚨 CRITICAL: Root Package Upgrade Strategy (PRIORITY)

**DO NOT use dependency overrides/resolutions unless absolutely necessary.**

The vulnerability is in package `{package_name}`, which may be a **transitive dependency** (dependency of a dependency).

### Step 1: Identify the Root Package
1. Determine which **direct dependency** (root package) in `{manifest_file}` depends on the vulnerable `{package_name}`
2. Examples:
   - If `copy-webpack-plugin` depends on vulnerable `tar`, upgrade `copy-webpack-plugin`
   - If `webpack` depends on vulnerable `tar`, upgrade `webpack`
   - Check the dependency tree to find the root cause

### Step 2: Upgrade the Root Package (PREFERRED)
1. **Upgrade the root package** to a version that uses a safe version of `{package_name}`
2. This is the **best practice** approach (like Dependabot does)
3. Benefits:
   - Maintains proper dependency relationships
   - Avoids override conflicts
   - Ensures compatibility with the package ecosystem
   - Prevents future override maintenance issues

### Step 3: Use Overrides ONLY as Last Resort
Only use `overrides`/`resolutions` if:
- The root package cannot be upgraded (no newer version available)
- Upgrading the root package would cause breaking changes that cannot be resolved
- The root package maintainer has explicitly stated they won't update the transitive dependency

### Step 4: Breaking Changes Analysis
Before suggesting a fix, analyze:
1. Is this a MAJOR version change (e.g., v4.x → v5.x)?
2. If yes, what breaking changes might occur?
3. Could this break the application?
4. Can breaking changes be mitigated?

Common breaking changes to check:
- API changes (removed/renamed methods, options)
- Configuration format changes
- Peer dependency requirements
- Node.js version requirements

## Task
1. **FIRST**: Identify which root package depends on `{package_name}`
2. **PREFER**: Upgrade that root package to a version with safe `{package_name}`
3. **ONLY IF NEEDED**: Use overrides if root package upgrade is not feasible
4. Clearly indicate if this is a MAJOR version upgrade
5. List any potential breaking changes
6. If the fix WILL LIKELY break the app, say so explicitly

## Response Format
---FIXED_CONTENT---
[Show ONLY the line(s) to change in {manifest_file}. If upgrading root package: show the root package version update. If using override: show the override entry.]
---ROOT_PACKAGE---
[Name of the root package that was upgraded, or "N/A" if using override]
---OVERRIDE_USED---
[YES or NO - whether dependency override was used]
---BREAKING_CHANGES---
[YES or NO]
---BREAKING_DETAILS---
[If YES: List specific breaking changes and what code needs to be updated. If NO: Write "No breaking changes expected"]
---EXPLANATION---
[Explain the fix approach:
- If root package upgrade: Explain which package was upgraded and why (e.g., "Upgraded copy-webpack-plugin from 11.x to 12.x, which uses tar ^6.0.0 instead of vulnerable tar 5.x")
- If override used: Explain why root package upgrade wasn't possible
- Include any manual steps needed]
"""
        
        # For regular manifest files
        truncation_note = ""
        task_note = ""
        if was_truncated:
            truncation_note = "\n\n**Note**: The file content has been truncated due to size. Only the relevant section is shown."
            task_note = "\n\nSince the file was truncated, provide ONLY the specific line(s) that need to change, not the entire file."

        # Analyse the manifest to determine if the vulnerable package is direct or transitive.
        # Use original_manifest_content when available (before any truncation/extraction).
        content_for_analysis = original_manifest_content or file_content
        is_npm = file_path.endswith("package.json")
        is_python = any(file_path.endswith(x) for x in ("requirements.txt", "Pipfile", "pyproject.toml"))

        if is_npm:
            is_direct, dep_analysis = self._check_package_in_manifest(content_for_analysis, package_name)
        elif is_python:
            is_direct, dep_analysis = self._check_python_package_in_manifest(content_for_analysis, package_name, file_path)
        else:
            is_direct, dep_analysis = False, ""

        # Build the lock-file note if this fix originated from a lock file
        lock_file_note = ""
        if is_lock_file_source:
            if "go.sum" in file_path.lower():
                lock_file_note = (
                    "\n\n> **Note**: Detected in `go.sum`. Do **not** edit `go.sum` by hand. "
                    "Change `go.mod` only; refresh checksums with `go get <module>@<version> && go mod tidy`."
                )
            else:
                lock_file_note = (
                    "\n\n> **Note**: This vulnerability was detected in a lock file. "
                    "The lock file will be regenerated automatically after you save changes to this manifest. "
                    "Do NOT edit the lock file directly."
                )

        # Build the dep-analysis block for the prompt
        dep_analysis_block = ""
        if dep_analysis:
            dep_analysis_block = f"""
## 🔍 Package Classification (Pre-Analysed)
{dep_analysis}
"""

        # Build the task instructions based on whether the package is direct or transitive
        if is_direct:
            strategy_note = (
                f"**`{package_name}` IS a direct dependency.** "
                f"Upgrade it directly to `{patched_version or 'the patched version'}`. "
                "Do NOT add overrides."
            )
            task_instructions = (
                f"1. Upgrade `{package_name}` from `{vulnerable_version or 'current'}` to `{patched_version or 'the patched version'}`.\n"
                "2. Only change that version number. Do NOT modify any other part of the file."
            )
        else:
            strategy_note = (
                f"**`{package_name}` is NOT a direct dependency — it is transitive.**\n\n"
                "## How npm resolves transitive dependencies — READ THIS FIRST\n"
                "When a root package specifies e.g. `\"ajv\": \"^6.10.0\"`, npm ALWAYS installs the "
                "**latest published version** that satisfies that range. Today that means npm resolves "
                "`^6.10.0` to `6.12.6` (or whatever the current latest 6.x is), which is patched. "
                "An `overrides` entry is only needed when the patched version is **outside** the "
                "range the root package specifies (e.g. root requires `^6.x` but safe version is `^7.x`). "
                "If the patched version (`>= " + (patched_version or "?") + "`) falls inside the range "
                "the root package already declares, **no override is needed — ever**. "
                "Running `npm install` after the root package bump will automatically pull in the safe version.\n\n"
                "## Your job\n"
                f"Identify which direct dependency above depends on `{package_name}` and upgrade it. "
                "That single version bump is the **complete fix**.\n\n"
                "🚫 **DO NOT add `overrides` or `resolutions` — not as a backup, not for safety, never.** "
                "If you have a root package to upgrade, overrides are wrong and will be rejected."
            )
            task_instructions = (
                f"1. Identify which direct dependency above depends on `{package_name}`.\n"
                "2. Upgrade that root package to its latest stable version.\n"
                "3. FIXED_CONTENT = **exactly one line**: the updated version entry for the root package. "
                "No override block, no other changes.\n"
                "4. OVERRIDE_USED = NO.\n"
                "5. If you cannot identify any root package at all, leave FIXED_CONTENT empty and explain. "
                "Do NOT fall back to overrides.\n\n"
                "## Correct response shape (example)\n"
                "```\n"
                "---FIXED_CONTENT---\n"
                "\"some-root-package\": \"^9.2.0\"\n"
                "---ROOT_PACKAGE---\n"
                "some-root-package\n"
                "---OVERRIDE_USED---\n"
                "NO\n"
                "---EXPLANATION---\n"
                "Upgraded some-root-package to ^9.2.0 which resolves ajv to a safe version within its declared range.\n"
                "```\n"
            )

        return f"""You are a security expert helping fix a dependency vulnerability.

## Vulnerability Details
- **Title**: {title}
- **Package**: `{package_name or "Unknown"}`
- **Vulnerable Version**: {vulnerable_version or "Unknown"}
- **Patched Version**: {patched_version or "Unknown"}
- **File**: `{file_path}`{truncation_note}{lock_file_note}

## Description
{description}
{dep_analysis_block}
## Current File Content
```
{file_content}
```

## 🚨 Fix Strategy
{strategy_note}

### When `overrides` IS acceptable (rare)
Only if the patched version is **outside** every root package's declared range AND none of those
root packages can be upgraded. If you have a root package to upgrade, overrides are wrong.

## Task
{task_instructions}{task_note}

## Response Format
Provide your response in the following format:
---FIXED_CONTENT---
[The specific line(s) with the fix, NOT the entire file. If upgrading root package: show the root package version update. If you cannot identify the root package: leave this section empty.]
---ROOT_PACKAGE---
[Name of the root package that was upgraded, or "N/A" if `{package_name}` is a direct dependency, or "UNKNOWN" if you could not determine it]
---OVERRIDE_USED---
[YES or NO — whether a dependency override/resolution entry was used]
---EXPLANATION---
[Explain the fix:
- If direct: "Upgraded `{package_name}` from `{vulnerable_version}` to `{patched_version}`"
- If root package upgrade: which package was upgraded and why (e.g. "Upgraded `webpack` from 4.x to 5.x which ships with `ajv` ^8.x instead of the vulnerable ^6.x")
- If override: explain why root package upgrade was not feasible
- If unknown: explain what additional information (e.g. lock file inspection) is needed to determine the correct fix]
"""
    
    def _build_secret_prompt(
        self,
        title: str,
        description: str,
        file_content: str,
        file_path: str,
        was_truncated: bool = False,
    ) -> str:
        """Build prompt for secret scanning issues."""
        truncation_note = ""
        task_note = ""
        if was_truncated:
            truncation_note = "\n\n**Note**: The file content has been truncated due to size."
            task_note = "\n\nSince the file was truncated, provide ONLY the specific line(s) that need to change."
        
        return f"""You are a security expert helping remove exposed secrets.

## Issue Details
- **Title**: {title}
- **File**: {file_path}{truncation_note}

## Description
{description}

## Current File Content
```
{file_content}
```

## Task
Please remove or replace the exposed secret with a secure alternative:
- Replace hardcoded secrets with environment variable references
- Add placeholder values with clear instructions
- Ensure the code still functions correctly{task_note}

## Response Format
Provide your response in two parts:
1. **FIXED_CONTENT**: {"The specific lines to change with the fix applied" if was_truncated else "The complete fixed file content"}
2. **EXPLANATION**: A brief explanation of what was changed

Format:
---FIXED_CONTENT---
[{"specific lines with fix" if was_truncated else "complete fixed file content here"}]
---EXPLANATION---
[your explanation here]
"""
    
    def _build_code_prompt(
        self,
        title: str,
        description: str,
        file_content: str,
        file_path: str,
        was_truncated: bool = False,
    ) -> str:
        """Build prompt for code scanning issues."""
        file_size = len(file_content)
        is_large_file = file_size > 50000  # Files larger than 50k chars
        
        if is_large_file:
            # For large files, use a diff/patch approach to avoid timeout issues
            return f"""You are a security expert helping fix a code vulnerability.

## Issue Details
- **Title**: {title}
- **File**: {file_path}
- **File Size**: {file_size:,} characters

## Description
{description}

## Current File Content
```
{file_content}
```

## Task
Please fix the security vulnerability while:
- Maintaining the original functionality
- Following security best practices
- Keeping the fix minimal and focused

## Response Format
Since this is a large file ({file_size:,} characters), provide your response in a diff/patch format:

1. **FIXED_CONTENT**: Provide the COMPLETE fixed file content (all lines from the original file, with only the necessary changes applied)
2. **EXPLANATION**: A brief explanation of what was changed and why

**CRITICAL**: 
- You MUST include the COMPLETE file content in FIXED_CONTENT
- Only modify the specific lines that need to be fixed for the security issue
- Do NOT remove or omit any other code
- The FIXED_CONTENT must be the complete file, not a snippet or diff

Format:
---FIXED_CONTENT---
[COMPLETE fixed file content here - all {file_size:,} characters, with only the security fix applied]
---EXPLANATION---
[your explanation here]
"""
        else:
            # For smaller files, use the standard approach
            truncation_note = ""
            if was_truncated:
                truncation_note = f"\n\n**Note**: The file content has been truncated due to size (showing first portion). Please provide the complete fixed file content based on the visible portion and your understanding of the security issue."
            else:
                truncation_note = "\n\n**Important**: You have the complete file content. Please provide the complete fixed file content."
            
            return f"""You are a security expert helping fix a code vulnerability.

## Issue Details
- **Title**: {title}
- **File**: {file_path}{truncation_note}

## Description
{description}

## Current File Content
```
{file_content}
```

## Task
Please fix the security vulnerability while:
- Maintaining the original functionality
- Following security best practices
- Keeping the fix minimal and focused
- **CRITICAL: You MUST return the COMPLETE fixed file content, not just the changed lines**

## Response Format
Provide your response in two parts:
1. **FIXED_CONTENT**: The COMPLETE fixed file content (all lines, all code, everything)
2. **EXPLANATION**: A brief explanation of what was changed and why

**IMPORTANT**: 
- Include ALL code from the original file
- Only modify the specific lines that need to be fixed
- Do NOT remove or omit any other code
- The FIXED_CONTENT must be the complete file, not a snippet

Format:
---FIXED_CONTENT---
[COMPLETE fixed file content here - include all lines from the original file, only changing what needs to be fixed]
---EXPLANATION---
[your explanation here]
"""
    
    def _parse_dependabot_metadata(self, response: str) -> Tuple[str, bool]:
        """
        Extract ROOT_PACKAGE and OVERRIDE_USED from a dependabot AI response.
        Returns (root_package, override_used).
        """
        root_package = "N/A"
        override_used = False

        if "---ROOT_PACKAGE---" in response:
            parts = response.split("---ROOT_PACKAGE---")
            if len(parts) > 1:
                rest = parts[1]
                end = rest.find("---")
                value = rest[:end].strip() if end != -1 else rest.strip()
                root_package = value or "N/A"

        if "---OVERRIDE_USED---" in response:
            parts = response.split("---OVERRIDE_USED---")
            if len(parts) > 1:
                rest = parts[1]
                end = rest.find("---")
                value = rest[:end].strip() if end != -1 else rest.strip()
                override_used = value.upper().startswith("YES")

        return root_package, override_used

    def _parse_response(
        self,
        response: str,
        original_content: str,
    ) -> tuple[str, str, bool, str]:
        """Parse AI response into fixed content, explanation, and breaking changes info."""
        fixed_content = original_content
        explanation = "No explanation provided."
        has_breaking_changes = False
        breaking_details = ""
        
        if "---FIXED_CONTENT---" in response:
            parts = response.split("---FIXED_CONTENT---")
            if len(parts) > 1:
                rest = parts[1]
                
                # Extract breaking changes info if present
                if "---BREAKING_CHANGES---" in rest:
                    content_part, rest = rest.split("---BREAKING_CHANGES---", 1)
                    fixed_content = content_part.strip()
                    
                    if "---BREAKING_DETAILS---" in rest:
                        breaking_part, rest = rest.split("---BREAKING_DETAILS---", 1)
                        has_breaking_changes = "YES" in breaking_part.upper()
                        
                        if "---EXPLANATION---" in rest:
                            details_part, expl_part = rest.split("---EXPLANATION---", 1)
                            breaking_details = details_part.strip()
                            explanation = expl_part.strip()
                        else:
                            breaking_details = rest.strip()
                    elif "---EXPLANATION---" in rest:
                        breaking_part, expl_part = rest.split("---EXPLANATION---", 1)
                        has_breaking_changes = "YES" in breaking_part.upper()
                        explanation = expl_part.strip()
                elif "---EXPLANATION---" in rest:
                    content_parts = rest.split("---EXPLANATION---")
                    fixed_content = content_parts[0].strip()
                    if len(content_parts) > 1:
                        explanation = content_parts[1].strip()
                else:
                    fixed_content = rest.strip()
        
        # Clean up code fences if present
        if fixed_content.startswith("```"):
            lines = fixed_content.split("\n")
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            fixed_content = "\n".join(lines)
        
        # If breaking changes, prepend warning to explanation
        if has_breaking_changes and breaking_details:
            explanation = f"⚠️ **WARNING: This fix may break your application!**\n\n**Breaking Changes:**\n{breaking_details}\n\n**Fix Details:**\n{explanation}"
        
        return fixed_content, explanation, has_breaking_changes, breaking_details
    
    def _detect_package_from_ai_fix(
        self,
        ai_fix: str,
        original_json: dict,
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        Try to detect which package and version the AI fix is targeting.
        Useful when the AI upgrades a ROOT PACKAGE instead of the vulnerable transitive one.
        Returns (package_name, new_version) or (None, None).
        """
        dep_keys = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]
        all_direct: dict = {}
        for key in dep_keys:
            all_direct.update(original_json.get(key, {}))

        # Pattern: "some-package": "^x.y.z"
        for m in re.finditer(r'"([^"]+)"\s*:\s*"([^"]+)"', ai_fix):
            pkg, ver = m.group(1), m.group(2)
            if pkg in all_direct and re.match(r'^[\^~>=<*]*\d', ver):
                return pkg, ver

        # Single-quoted variant
        for m in re.finditer(r"'([^']+)'\s*:\s*'([^']+)'", ai_fix):
            pkg, ver = m.group(1), m.group(2)
            if pkg in all_direct and re.match(r'^[\^~>=<*]*\d', ver):
                return pkg, ver

        return None, None

    def _apply_dependency_fix(
        self,
        original_content: str,
        ai_fix: str,
        package_name: str,
        patched_version: Optional[str],
        root_package: Optional[str] = None,
    ) -> str:
        """
        Apply a dependency version fix to the original file content.
        Instead of replacing the entire file, find and update the specific package line.
        Handles both direct upgrades and root-package (transitive) upgrades.
        """
        # Clean up the AI fix - extract just the version info if possible
        ai_fix_clean = ai_fix.strip()

        # Try to parse original as JSON (for package.json)
        try:
            original_json = json.loads(original_content)
            dep_keys = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]

            def _update_package(pkg: str, version_hint: Optional[str]) -> Optional[str]:
                """Find pkg in original JSON and update its version. Returns new JSON or None."""
                new_ver = self._extract_version_from_fix(ai_fix_clean, pkg, version_hint)
                if not new_ver:
                    return None
                for key in dep_keys:
                    if key in original_json and pkg in original_json[key]:
                        original_json[key][pkg] = new_ver
                        return json.dumps(original_json, indent=2) + "\n"
                return None

            # 1. Direct fix: vulnerable package IS in the manifest
            result = _update_package(package_name, patched_version)
            if result:
                return result

            # 2. Root package hint provided by AI response metadata
            if root_package and root_package not in ("N/A", "UNKNOWN", ""):
                result = _update_package(root_package, None)
                if result:
                    return result

            # 3. Detect the target package from the AI fix snippet itself
            detected_pkg, detected_ver = self._detect_package_from_ai_fix(ai_fix_clean, original_json)
            if detected_pkg and detected_ver:
                for key in dep_keys:
                    if key in original_json and detected_pkg in original_json[key]:
                        original_json[key][detected_pkg] = detected_ver
                        return json.dumps(original_json, indent=2) + "\n"

            # 4. Override entry: if the AI added an overrides/resolutions block
            if "overrides" in original_json and package_name in original_json["overrides"]:
                new_ver = self._extract_version_from_fix(ai_fix_clean, package_name, patched_version)
                if new_ver:
                    original_json["overrides"][package_name] = new_ver
                    return json.dumps(original_json, indent=2) + "\n"

        except json.JSONDecodeError:
            pass

        # Fallback: regex replacement for non-JSON formats (requirements.txt, Pipfile, etc.)
        target_pkg = root_package if (root_package and root_package not in ("N/A", "UNKNOWN", "")) else package_name
        patterns = [
            # JSON format: "package": "^1.2.3"
            (rf'("{re.escape(target_pkg)}"\s*:\s*)"[^"]*"',
             rf'\1"{self._extract_version_from_fix(ai_fix_clean, target_pkg, patched_version) or "^" + (patched_version or "latest")}"'),
            # Requirements.txt format: package==1.2.3 or package>=1.2.3
            (rf'^{re.escape(target_pkg)}[=<>!~]+.*$',
             f'{target_pkg}>={patched_version or "latest"}'),
        ]

        result_str = original_content
        for pattern, replacement in patterns:
            new_result = re.sub(pattern, replacement, result_str, flags=re.MULTILINE)
            if new_result != result_str:
                return new_result

        # If no replacement worked, return original (AI should provide full content)
        return ai_fix_clean if len(ai_fix_clean) > 100 else original_content
    
    def _extract_version_from_fix(
        self,
        ai_fix: str,
        package_name: str,
        patched_version: Optional[str],
    ) -> Optional[str]:
        """Extract version string from AI fix output."""
        import re
        
        # Try to find version in AI output
        # Pattern: "package": "^1.2.3" or package: ^1.2.3
        patterns = [
            rf'"{re.escape(package_name)}"\s*:\s*"([^"]+)"',  # JSON format
            rf"'{re.escape(package_name)}'\s*:\s*'([^']+)'",  # Single quotes
            rf'{re.escape(package_name)}\s*[=:]\s*["\']?([^\s"\']+)',  # Generic
            r'"([^"]+)"',  # Just a quoted version
            r'\^(\d+\.\d+\.\d+)',  # Caret version
            r'>=?(\d+\.\d+\.\d+)',  # Greater than version
        ]
        
        for pattern in patterns:
            match = re.search(pattern, ai_fix)
            if match:
                version = match.group(1)
                # Validate it looks like a version
                if re.match(r'^[\^~>=<]*\d', version):
                    return version
        
        # Default to patched version with caret
        if patched_version:
            return f"^{patched_version}"
        
        return None
    
    def _generate_diff(
        self,
        original: str,
        fixed: str,
        file_path: str,
    ) -> str:
        """Generate a unified diff between original and fixed content."""
        original_lines = original.splitlines(keepends=True)
        fixed_lines = fixed.splitlines(keepends=True)
        
        diff = unified_diff(
            original_lines,
            fixed_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
        
        return "".join(diff)
    
    def _requires_review(
        self,
        category: FixCategory,
        fixed_content: str,
        original_content: str,
    ) -> bool:
        """Determine if the fix requires human review."""
        # Always require review for:
        # - Secret removals (sensitive)
        # - Large changes
        # - Code fixes
        
        if category == FixCategory.secret_removal:
            return True
        
        if category == FixCategory.code_fix:
            return True
        
        # Calculate change size
        original_lines = len(original_content.splitlines())
        fixed_lines = len(fixed_content.splitlines())
        
        # If more than 20% of lines changed, require review
        if abs(fixed_lines - original_lines) > original_lines * 0.2:
            return True
        
        return False
    
    def generate_commit_message(
        self,
        issue_type: str,
        title: str,
        package_name: Optional[str] = None,
    ) -> str:
        """Generate a commit message for a fix."""
        prefix_map = {
            "dependabot": "fix(deps)",
            "secret_scanning": "security(secret)",
            "code_scanning": "fix(security)",
        }
        
        prefix = prefix_map.get(issue_type, "fix")
        
        if package_name:
            return f"{prefix}: update {package_name} - {title}"
        
        return f"{prefix}: {title}"
    
    async def analyze_dismissability(
        self,
        issue_type: str,
        severity: str,
        title: str,
        description: str,
        package_name: Optional[str] = None,
        cve_id: Optional[str] = None,
        vulnerable_version: Optional[str] = None,
        patched_version: Optional[str] = None,
        installed_version: Optional[str] = None,
        file_content: Optional[str] = None,
        repository_tree: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Analyze whether a security issue can be safely dismissed.
        Returns recommendation with reason and explanation.
        """
        if not self.client:
            return {
                "dismissable": False,
                "reason": None,
                "explanation": "AI service not configured. Unable to analyze.",
                "claude_api_status": "skipped",
                "input_tokens": None,
                "output_tokens": None,
                "response_chars": 0,
                "model": self.settings.llm_model,
            }
        
        # Build dismiss reasons based on issue type
        if issue_type == "dependabot":
            reasons = """
- fix_started: A fix has already been started
- no_bandwidth: No bandwidth to fix this
- tolerable_risk: Risk is tolerable to this project
- inaccurate: This alert is inaccurate or incorrect
- not_used: Vulnerable code is not actually used"""
        elif issue_type == "secret_scanning":
            reasons = """
- false_positive: This is a false positive
- wont_fix: Won't fix - acceptable risk
- revoked: Secret has been revoked
- used_in_tests: Used in tests only"""
        else:  # code_scanning
            reasons = """
- false_positive: This is a false positive
- wont_fix: Won't fix - acceptable risk
- used_in_tests: Used in tests only"""
        
        prompt = f"""You are a security expert analyzing whether a security alert can be safely dismissed.

## Alert Details
- **Type**: {issue_type.replace('_', ' ').title()}
- **Severity**: {severity.upper()}
- **Title**: {title}
{f"- **CVE**: {cve_id}" if cve_id else ""}
{f"- **Package**: {package_name}" if package_name else ""}
{f"- **Vulnerable Version Range**: {vulnerable_version}" if vulnerable_version else ""}
{f"- **Patched Version**: {patched_version}" if patched_version else ""}
{f"- **Currently Installed Version**: {installed_version}" if installed_version else ""}

## Description
{description}
{f"""

## Repository Structure (for context)
The following shows the project's file structure to help understand the codebase context:
```
{repository_tree}
```

This structure helps identify:
- The type of project (React, Node.js, Python, etc.)
- Where dependencies are managed
- The overall architecture and organization
- Related files that might be affected by the vulnerability
""" if repository_tree else ""}
{f"""

## Current File Content (for context)
The following is a snippet of the dependency file showing the actual installed version:
```
{file_content[:2000]}
```

**IMPORTANT**: Check if the installed version ({installed_version}) is actually within the vulnerable version range ({vulnerable_version}). If the installed version is NOT vulnerable (e.g., it's already patched, or it's a different major version that's not affected), then this issue can likely be dismissed as "inaccurate" or "not_used".
""" if installed_version and file_content else ""}

## Valid Dismiss Reasons
{reasons}

## Critical Questions to Answer

**1. Can we dismiss this issue?**
   - **FIRST**: Check if the installed version is actually vulnerable. If the installed version is NOT in the vulnerable range, this is likely a false positive and can be dismissed.
   - Analyze the severity level and actual risk
   - Consider if the vulnerability affects real-world usage scenarios
   - Evaluate whether the vulnerable code is actually used in production
   - Assess if there are valid technical or business reasons to dismiss

**2. What is the potential effect if we dismiss this issue?**
   - Describe the security impact if this vulnerability is left unpatched
   - Explain what attackers could potentially exploit
   - Detail the scope of potential damage (data breach, system compromise, etc.)
   - Consider the attack surface and likelihood of exploitation

**3. Is the risk bearable?**
   - Evaluate if the potential impact is acceptable for this project
   - Consider the context: is this a critical production system or a low-risk environment?
   - Assess whether the vulnerability requires immediate attention or can be deferred
   - Determine if the risk can be mitigated through other means (network controls, monitoring, etc.)

## Task
Based on your analysis of the three questions above:
1. **CRITICAL FIRST STEP**: Verify if the installed version is actually vulnerable. Compare the installed version ({installed_version if installed_version else "unknown"}) with the vulnerable version range ({vulnerable_version}). If versions don't match (e.g., installed is v4.x but vulnerability only affects v5.x), this is likely a false positive.
2. Determine if this issue can be safely dismissed (YES or NO)
3. If dismissable, select the most appropriate reason from the valid dismiss reasons list (use "inaccurate" if the version doesn't match)
4. Provide a comprehensive explanation that addresses:
   - Whether the installed version is actually vulnerable (this is the most important factor)
   - Your answer to "Can we dismiss this issue?"
   - The potential effects if dismissed
   - Whether the risk is bearable and why
   - Your overall recommendation

## Response Format
Respond with EXACTLY this format:
---DISMISSABLE---
[YES or NO]
---REASON---
[one of the valid dismiss reason codes, or NONE if not dismissable]
---EXPLANATION---
[Your detailed explanation addressing all three questions: can we dismiss, what are the potential effects, and is the risk bearable. Be specific about the security implications.]
"""
        
        try:
            # Run blocking LLM call in a thread so the event loop stays
            # responsive and other requests (e.g. dismiss) can be processed
            completion = await asyncio.to_thread(
                self.client.chat.completions.create,
                model=self.settings.llm_model,
                max_tokens=1024,
                messages=[
                    {
                        "role": "user",
                        "content": prompt,
                    }
                ],
            )

            response_text = completion.choices[0].message.content or ""
            usage_obj = getattr(completion, "usage", None)
            in_t = getattr(usage_obj, "prompt_tokens", None) if usage_obj else None
            out_t = getattr(usage_obj, "completion_tokens", None) if usage_obj else None
            
            # Parse response
            dismissable = False
            reason = None
            explanation = "Unable to parse AI response."
            
            if "---DISMISSABLE---" in response_text:
                parts = response_text.split("---DISMISSABLE---")
                if len(parts) > 1:
                    rest = parts[1]
                    
                    if "---REASON---" in rest:
                        dismiss_part, rest = rest.split("---REASON---", 1)
                        dismissable = "YES" in dismiss_part.upper()
                        
                        if "---EXPLANATION---" in rest:
                            reason_part, expl_part = rest.split("---EXPLANATION---", 1)
                            reason_text = reason_part.strip().lower()
                            
                            # Map to valid reasons
                            valid_reasons = [
                                "fix_started", "no_bandwidth", "tolerable_risk",
                                "inaccurate", "not_used", "false_positive",
                                "wont_fix", "revoked", "used_in_tests"
                            ]
                            
                            for vr in valid_reasons:
                                if vr in reason_text:
                                    reason = vr
                                    break
                            
                            explanation = expl_part.strip()
            
            return {
                "dismissable": dismissable,
                "reason": reason if dismissable else None,
                "explanation": explanation,
                "claude_api_status": "success",
                "input_tokens": int(in_t) if in_t is not None else None,
                "output_tokens": int(out_t) if out_t is not None else None,
                "response_chars": len(response_text),
                "model": self.settings.llm_model,
            }
            
        except Exception as e:
            return {
                "dismissable": False,
                "reason": None,
                "explanation": f"Error analyzing issue: {str(e)}",
                "claude_api_status": "failure",
                "input_tokens": None,
                "output_tokens": None,
                "response_chars": 0,
                "model": self.settings.llm_model,
            }