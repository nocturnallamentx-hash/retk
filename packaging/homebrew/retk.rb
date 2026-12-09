class Retk < Formula
  desc "Modular reverse-engineering toolkit for ELF and PE binaries"
  homepage "https://github.com/nocturnallamentx-hash/retk"
  url "https://github.com/nocturnallamentx-hash/retk/releases/download/v0.1.0/retk-0.1.0.tar.gz"
  sha256 "82bf74478a8704791e9bb51e6b01999b5e8db84636ae97374be0bad4649e1d48"
  license "Apache-2.0"
  head "https://github.com/nocturnallamentx-hash/retk.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "ninja" => :build
  depends_on "capstone"

  def install
    system "cmake", "-S", ".", "-B", "build", "-G", "Ninja",
           "-DCMAKE_BUILD_TYPE=Release",
           "-DRETK_WERROR=OFF",
           *std_cmake_args
    system "cmake", "--build", "build"
    system "ctest", "--test-dir", "build", "--output-on-failure"
    system "cmake", "--install", "build"
  end

  test do
    assert_match "0.1.0", shell_output("#{bin}/retk --version")
    assert_match "loader", shell_output("#{bin}/retk caps")
  end
end
