#!/usr/bin/env python3
"""Score local images using Apple's Vision framework aesthetic analysis.

macOS-only: requires the PyObjC frameworks (Foundation, Vision), which are
not available on the Linux CI runner.
"""

import argparse
import os
from collections.abc import Callable
from typing import Any

from Foundation import NSURL
import Vision

ScoreResult = dict[str, Any]
CompletionHandler = Callable[[Any, Any], None]


def get_local_aesthetic_score(file_path: str) -> ScoreResult:
    score_container: ScoreResult = {
        "filename": file_path,
        "score": 0.0,
        "is_utility": False,
        "error": None,
    }

    if not os.path.exists(file_path):
        score_container["error"] = "File not found."
        return score_container

    # Convert the local path into a native Apple file URL
    file_url = NSURL.fileURLWithPath_(os.path.abspath(file_path))

    # Initialize the Apple Vision handler with the local file
    handler = Vision.VNImageRequestHandler.alloc().initWithURL_options_(file_url, None)

    def completion_handler(request: Any, error: Any) -> None:
        if error:
            score_container["error"] = error.localizedDescription()
            return

        results = request.results()
        # FIX: Ensure results exist and grab the first observation from the array
        if results and len(results) > 0:
            observation = results[0]
            score_container["score"] = observation.overallScore()
            score_container["is_utility"] = observation.isUtility()

    request = Vision.VNCalculateImageAestheticsScoresRequest.alloc().initWithCompletionHandler_(
        completion_handler
    )

    success, error = handler.performRequests_error_([request], None)
    if not success and error:
        score_container["error"] = error.localizedDescription()

    return score_container


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Score local images in descending order using Vision Framework."
    )
    parser.add_argument(
        "filenames", nargs="+", help="Space-separated list of local photo filenames"
    )
    args = parser.parse_args()

    print(f"Analyzing {len(args.filenames)} files...\n")

    results_list: list[ScoreResult] = []

    # Process all images first
    for filename in args.filenames:
        result = get_local_aesthetic_score(filename)
        results_list.append(result)

    # Sort the results: items with errors go to the bottom, successful scores sorted descending
    results_list.sort(key=lambda x: (x["error"] is not None, -x["score"]))

    # Print the sorted table
    print(f"{'Filename':<25} | {'Aesthetic Score':<15} | {'Is Utility?'}")
    print("-" * 60)

    for item in results_list:
        if item["error"]:
            print(f"{item['filename']:<25} | Error: {item['error']}")
        else:
            score_str = f"{item['score']:.4f}"
            utility_str = "Yes" if item["is_utility"] else "No"
            print(f"{item['filename']:<25} | {score_str:<15} | {utility_str}")

    # Highlight the winner
    valid_results = [r for r in results_list if r["error"] is None]
    if valid_results:
        winner = valid_results[0]
        print("-" * 60)
        print(f"🏆 BEST PHOTO: {winner['filename']} (Score: {winner['score']:.4f})")


if __name__ == "__main__":
    main()
