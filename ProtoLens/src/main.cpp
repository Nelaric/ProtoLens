// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Start the console application using the launcher's argument
 * vector.
 */
import std;
import protolens.application;

/**
 * @brief Pass the standard streams and process arguments to the
 * application.
 * @param argc Number of arguments supplied by the runtime.
 * @param argv Character arrays owned by the runtime.
 * @validation ProcessArguments adapts the vector. Application::Run checks
 * the invocation.
 * @return The application status for this request.
 */
int main(int argc, char* argv[])
{
    const protolens::application::ProcessArguments arguments(argc, argv);
    const protolens::application::Application application(std::cout, std::cerr);
    return application.Run(arguments.View());
}
